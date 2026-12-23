#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_usb.h>
#include <furi_hal_usb_hid.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/text_input.h>
#include <gui/modules/widget.h>
#include <storage/storage.h>
#include <input/input.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "totp.h"
#include "lockbox_crypto.h"

/* ZeroFIDO is linked into this FAP as a private library. */
extern int32_t zerofido_main(void* p);

/*
 * Switch temporarily from the active USB interface to the standard HID
 * keyboard interface, type printable ASCII, then restore the previous mode.
 * Call only from an explicit user-confirmed action. Never invoke on entry open.
 */
static bool lockbox_hid_type_text(const char* text) {
    if(!text || !text[0]) return false;
    FuriHalUsbInterface* previous = furi_hal_usb_get_config();
    if(!furi_hal_usb_set_config(&usb_hid, NULL)) return false;
    furi_delay_ms(500);
    bool ok = furi_hal_hid_is_connected();
    for(const unsigned char* p = (const unsigned char*)text; ok && *p; p++) {
        if(*p < 32 || *p > 126) { ok = false; break; }
        uint16_t key = HID_ASCII_TO_KEY(*p);
        if(key == HID_KEYBOARD_NONE ||
           !furi_hal_hid_kb_press(key)) { ok = false; break; }
        furi_delay_ms(12);
        if(!furi_hal_hid_kb_release(key)) { ok = false; break; }
        furi_delay_ms(12);
    }
    (void)furi_hal_hid_kb_release_all();
    if(previous) {
        (void)furi_hal_usb_set_config(previous, NULL);
        furi_delay_ms(250);
    }
    return ok;
}

#define MAX_ACCOUNTS 12
#define LABEL_LEN 25
#define USERNAME_LEN 49
#define SAVED_PASSWORD_LEN 65
#define SECRET_LEN 65
#define DATA_DIR "/ext/apps_data/lockbox"
#define LEGACY_FILE DATA_DIR "/accounts.txt"
#define ENCRYPTED_FILE DATA_DIR "/accounts.enc"
#define TEMP_FILE DATA_DIR "/accounts.tmp"
#define VIEW_MENU 0
#define VIEW_TEXT 1
#define VIEW_CODE 2
#define VIEW_STATUS 3
#define MENU_ADD 0
#define MENU_U2F 1
#define PASSWORD_LEN 32
#define PLAIN_MAX (MAX_ACCOUNTS * (LABEL_LEN + USERNAME_LEN + SAVED_PASSWORD_LEN + SECRET_LEN + 4))
#define BLOB_HEADER 53
#define BLOB_MAX (BLOB_HEADER + PLAIN_MAX)
#define FORMAT_MAGIC "LOCKBX1"

typedef struct { char label[LABEL_LEN]; char username[USERNAME_LEN]; char saved_password[SAVED_PASSWORD_LEN]; char secret[SECRET_LEN]; } Account;
typedef enum { GateUnlock, GateCreate, GateConfirm } GateMode;
typedef struct {
    ViewDispatcher* dispatcher;
    Gui* gui;
    Submenu* menu;
    TextInput* text_input;
    Widget* code_view;
    Widget* status_view;
    Storage* storage;
    Account accounts[MAX_ACCOUNTS];
    size_t count, selected;
    char label_buffer[LABEL_LEN], secret_buffer[SECRET_LEN];
    char password[PASSWORD_LEN], first_password[PASSWORD_LEN];
    uint8_t key[LOCKBOX_KEY_SIZE];
    uint8_t blob[BLOB_MAX];
    size_t blob_length;
    bool showing_code;
    bool launch_u2f;
    GateMode gate_mode;
} LockboxApp;

static void menu_rebuild(LockboxApp* app);
static void show_code(LockboxApp* app, size_t index);
static void secret_done(void* context);
static void unlock_done(void* context);
static void create_done(void* context);
static void confirm_done(void* context);
static void launch_u2f(LockboxApp* app);

static bool account_valid(const char* secret) {
    uint8_t decoded[40]; size_t n=0;
    bool ok=lockbox_base32_decode(secret,decoded,sizeof(decoded),&n);
    memset(decoded,0,sizeof(decoded));
    return ok;
}

static bool parse_accounts(LockboxApp* app,const char* plain,size_t length) {
    app->count=0;
    size_t used=0;
    char line[LABEL_LEN+USERNAME_LEN+SAVED_PASSWORD_LEN+SECRET_LEN+4];
    for(size_t i=0;i<=length;i++) {
        char ch=(i==length)?'\n':plain[i];
        if(ch=='\n') {
            line[used]='\0';
            char* fields[4]={0};
            size_t field_count=1;
            fields[0]=line;
            for(char* p=line;*p;p++) {
                if(*p=='|') {
                    *p='\0';
                    if(field_count<4) fields[field_count++]=p+1;
                    else { field_count=0; break; }
                }
            }
            if(field_count==2 && app->count<MAX_ACCOUNTS) {
                /* Legacy label|secret records remain readable. */
                if(strlen(fields[0])<LABEL_LEN && strlen(fields[1])<SECRET_LEN && account_valid(fields[1])) {
                    Account* a=&app->accounts[app->count++];
                    strlcpy(a->label,fields[0],LABEL_LEN);
                    strlcpy(a->secret,fields[1],SECRET_LEN);
                }
            } else if(field_count==4 && app->count<MAX_ACCOUNTS) {
                bool has_password=fields[2][0]!='\0';
                bool has_totp=fields[3][0]!='\0';
                if(strlen(fields[0])<LABEL_LEN && strlen(fields[1])<USERNAME_LEN &&
                   strlen(fields[2])<SAVED_PASSWORD_LEN && strlen(fields[3])<SECRET_LEN &&
                   (has_password || has_totp) && (!has_totp || account_valid(fields[3]))) {
                    Account* a=&app->accounts[app->count++];
                    strlcpy(a->label,fields[0],LABEL_LEN);
                    strlcpy(a->username,fields[1],USERNAME_LEN);
                    strlcpy(a->saved_password,fields[2],SAVED_PASSWORD_LEN);
                    strlcpy(a->secret,fields[3],SECRET_LEN);
                }
            }
            used=0;
        } else if(ch!='\r' && used<sizeof(line)-1) {
            line[used++]=ch;
        } else if(ch!='\r') return false;
    }
    return true;
}

static bool load_legacy_accounts(LockboxApp* app) {
    if(!storage_file_exists(app->storage,LEGACY_FILE)) return true;
    File* file=storage_file_alloc(app->storage);
    bool ok=storage_file_open(file,LEGACY_FILE,FSAM_READ,FSOM_OPEN_EXISTING);
    char plain[PLAIN_MAX+1]; size_t length=0;
    if(ok) {
        while(length<PLAIN_MAX && !storage_file_eof(file)) {
            size_t n=storage_file_read(file,plain+length,PLAIN_MAX-length);
            if(!n) break;
            length+=n;
        }
        ok=storage_file_eof(file) && parse_accounts(app,plain,length);
    }
    storage_file_close(file); storage_file_free(file);
    memset(plain,0,sizeof(plain));
    return ok;
}

static bool save_accounts(LockboxApp* app) {
    uint8_t plain[PLAIN_MAX]; size_t length=0;
    memset(plain,0,sizeof(plain));
    for(size_t i=0;i<app->count;i++) {
        Account* a=&app->accounts[i];
        const char* fields[4]={a->label,a->username,a->saved_password,a->secret};
        for(size_t j=0;j<4;j++) {
            size_t n=strlen(fields[j]);
            if(length+n+2>sizeof(plain)) { memset(plain,0,sizeof(plain)); return false; }
            memcpy(plain+length,fields[j],n); length+=n;
            if(j<3) plain[length++]='|';
        }
        plain[length++]='\n';
    }
    uint8_t blob[BLOB_MAX]; memset(blob,0,sizeof(blob));
    memcpy(blob,FORMAT_MAGIC,7);
    memcpy(blob+7,app->blob+7,LOCKBOX_SALT_SIZE);
    lockbox_random(blob+23,LOCKBOX_NONCE_SIZE);
    blob[51]=(uint8_t)(length>>8); blob[52]=(uint8_t)length;
    bool encrypted=lockbox_encrypt(app->key,blob+23,plain,blob+53,length,blob+35);
    if(!encrypted) { memset(plain,0,sizeof(plain)); memset(blob,0,sizeof(blob)); return false; }

    storage_common_mkdir(app->storage,DATA_DIR);
    File* file=storage_file_alloc(app->storage);
    bool ok=storage_file_open(file,TEMP_FILE,FSAM_WRITE,FSOM_CREATE_ALWAYS);
    if(ok) {
        size_t total=53+length;
        ok=storage_file_write(file,blob,total)==total && storage_file_sync(file);
    }
    storage_file_close(file); storage_file_free(file);
    if(ok) ok=storage_common_rename(app->storage,TEMP_FILE,ENCRYPTED_FILE)==FSE_OK;
    if(ok && storage_file_exists(app->storage,LEGACY_FILE))
        storage_common_remove(app->storage,LEGACY_FILE);
    if(ok) { memcpy(app->blob,blob,53); app->blob_length=53+length; }
    memset(plain,0,sizeof(plain)); memset(blob,0,sizeof(blob));
    return ok;
}

static bool load_encrypted(LockboxApp* app) {
    File* file=storage_file_alloc(app->storage);
    bool ok=storage_file_open(file,ENCRYPTED_FILE,FSAM_READ,FSOM_OPEN_EXISTING);
    uint64_t size=ok?storage_file_size(file):0;
    if(!ok || size<53 || size>BLOB_MAX) ok=false;
    if(ok) {
        app->blob_length=storage_file_read(file,app->blob,(size_t)size);
        ok=app->blob_length==(size_t)size && memcmp(app->blob,FORMAT_MAGIC,7)==0;
    }
    storage_file_close(file); storage_file_free(file);
    return ok;
}

static bool decrypt_accounts(LockboxApp* app) {
    if(app->blob_length<53) return false;
    size_t length=((size_t)app->blob[51]<<8)|app->blob[52];
    if(length>PLAIN_MAX || app->blob_length!=53+length) return false;
    uint8_t plain[PLAIN_MAX+1]; memset(plain,0,sizeof(plain));
    bool ok=lockbox_decrypt(app->key,app->blob+23,app->blob+53,plain,length,app->blob+35);
    if(ok) ok=parse_accounts(app,(const char*)plain,length);
    memset(plain,0,sizeof(plain));
    return ok;
}

static void status_show(LockboxApp* app,const char* title,const char* message) {
    widget_reset(app->status_view);
    widget_add_string_element(app->status_view,64,16,AlignCenter,AlignCenter,FontPrimary,title);
    widget_add_string_element(app->status_view,64,34,AlignCenter,AlignCenter,FontSecondary,message);
    widget_add_string_element(app->status_view,64,56,AlignCenter,AlignCenter,FontSecondary,"Back to continue");
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_STATUS);
}

static void code_refresh(LockboxApp* app) {
    if(!app->showing_code || app->selected>=app->count) return;
    uint8_t decoded[40]; size_t decoded_length=0; char code[7]="------";
    if(lockbox_base32_decode(app->accounts[app->selected].secret,decoded,sizeof(decoded),&decoded_length))
        lockbox_totp_generate(decoded,decoded_length,furi_hal_rtc_get_timestamp(),code);
    memset(decoded,0,sizeof(decoded));
    widget_reset(app->code_view);
    widget_add_string_element(app->code_view,64,10,AlignCenter,AlignBottom,FontPrimary,app->accounts[app->selected].label);
    widget_add_string_element(app->code_view,64,34,AlignCenter,AlignCenter,FontBigNumbers,code);
    uint32_t now=furi_hal_rtc_get_timestamp();
    char timer[24]; snprintf(timer,sizeof(timer),"Refresh in %lu s",(unsigned long)(30U-(now%30U)));
    widget_add_string_element(app->code_view,64,55,AlignCenter,AlignCenter,FontSecondary,timer);
}

static void tick_callback(void* context) {
    LockboxApp* app=context;
    if(app->showing_code) code_refresh(app);
}

static bool navigation_callback(void* context) {
    LockboxApp* app=context;
    if(app->showing_code) app->showing_code=false;
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
    return true;
}

static void begin_create(LockboxApp* app);

static void set_password_callback(LockboxApp* app,TextInputCallback callback,const char* title) {
    memset(app->password,0,sizeof(app->password));
    text_input_reset(app->text_input);
    text_input_set_header_text(app->text_input,title);
    text_input_set_minimum_length(app->text_input,8);
    text_input_set_result_callback(app->text_input,callback,app,app->password,sizeof(app->password),true);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
}

static void unlock_done(void* context) {
    LockboxApp* app=context;
    if(!lockbox_derive_key(app->password,strlen(app->password),app->blob+7,app->key) ||
       !decrypt_accounts(app)) {
        memset(app->key,0,sizeof(app->key));
        memset(app->password,0,sizeof(app->password));
        set_password_callback(app,unlock_done,"Incorrect PIN. Try again");
        return;
    }
    memset(app->password,0,sizeof(app->password));
    menu_rebuild(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
}

static void confirm_done(void* context) {
    LockboxApp* app=context;
    if(strcmp(app->password,app->first_password)!=0) {
        memset(app->first_password,0,sizeof(app->first_password));
        set_password_callback(app,create_done,"PINs did not match. Try again");
        return;
    }
    memset(app->first_password,0,sizeof(app->first_password));
    uint8_t salt[LOCKBOX_SALT_SIZE];
    lockbox_random(salt,sizeof(salt));
    bool derived=lockbox_derive_key(app->password,strlen(app->password),salt,app->key);
    memset(app->password,0,sizeof(app->password));
    if(!derived) { status_show(app,"LOCKBOX","Could not create key"); return; }
    /* Store the new salt in the in-memory header; save_accounts generates a fresh salt below. */
    memcpy(app->blob+7,salt,sizeof(salt));
    memset(salt,0,sizeof(salt));
    if(!save_accounts(app)) {
        memset(app->key,0,sizeof(app->key));
        status_show(app,"LOCKBOX","Encrypted save failed");
        return;
    }
    menu_rebuild(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
}

static void create_done(void* context) {
    LockboxApp* app=context;
    strlcpy(app->first_password,app->password,sizeof(app->first_password));
    set_password_callback(app,confirm_done,"Confirm PIN");
}

static void begin_create(LockboxApp* app) {
    set_password_callback(app,create_done,"Create PIN (8+ chars)");
}

static void label_done(void* context) {
    LockboxApp* app=context;
    if(app->label_buffer[0]=='\0') { view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU); return; }
    app->secret_buffer[0]='\0';
    text_input_reset(app->text_input);
    text_input_set_header_text(app->text_input,"Base32 setup key");
    text_input_set_result_callback(app->text_input,secret_done,app,app->secret_buffer,sizeof(app->secret_buffer),true);
}

static void secret_done(void* context) {
    LockboxApp* app=context;
    if(app->count<MAX_ACCOUNTS && account_valid(app->secret_buffer)) {
        strlcpy(app->accounts[app->count].label,app->label_buffer,LABEL_LEN);
        strlcpy(app->accounts[app->count].secret,app->secret_buffer,SECRET_LEN);
        app->count++;
            if(!save_accounts(app)) {
            memset(app->secret_buffer,0,sizeof(app->secret_buffer));
            status_show(app,"LOCKBOX","Could not save encrypted data");
            return;
        }
    }
    memset(app->secret_buffer,0,sizeof(app->secret_buffer));
    menu_rebuild(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
}

static void launch_u2f(LockboxApp* app) {
    /*
     * Stop LOCKBOX's dispatcher first. The caller's main loop will release
     * LOCKBOX's GUI views before entering ZeroFIDO, then recreate them after
     * ZeroFIDO has shut down its USB transport and GUI resources.
     */
    app->launch_u2f = true;
    view_dispatcher_stop(app->dispatcher);
}

static void menu_callback(void* context,InputType type,uint32_t index) {
    LockboxApp* app=context;
    if(index==MENU_U2F) {
        if(type==InputTypeShort) launch_u2f(app);
        return;
    }
    if(index==MENU_ADD) {
        if(type!=InputTypeShort || app->count>=MAX_ACCOUNTS) return;
        app->label_buffer[0]='\0';
        text_input_reset(app->text_input);
        text_input_set_header_text(app->text_input,"Account name");
        text_input_set_result_callback(app->text_input,label_done,app,app->label_buffer,sizeof(app->label_buffer),true);
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
        return;
    }
    size_t account=index-2;
    if(account>=app->count) return;
    if(type==InputTypeLong) {
        for(size_t i=account;i+1<app->count;i++) app->accounts[i]=app->accounts[i+1];
        app->count--;
        save_accounts(app);
        menu_rebuild(app);
    } else if(type==InputTypeShort) show_code(app,account);
}

static void menu_rebuild(LockboxApp* app) {
    submenu_reset(app->menu);
    submenu_set_header(app->menu,"LOCKBOX Authenticator");
    submenu_add_item_ex(app->menu,"+ Add account",MENU_ADD,menu_callback,app);
    submenu_add_item_ex(app->menu,"U2F Security Key",MENU_U2F,menu_callback,app);
    for(size_t i=0;i<app->count;i++)
        submenu_add_item_ex(app->menu,app->accounts[i].label,(uint32_t)i+2,menu_callback,app);
}

static void show_code(LockboxApp* app,size_t index) {
    app->selected=index; app->showing_code=true; code_refresh(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_CODE);
}

static void lockbox_ui_init(LockboxApp* app) {
    app->dispatcher = view_dispatcher_alloc();
    app->menu = submenu_alloc();
    app->text_input = text_input_alloc();
    app->code_view = widget_alloc();
    app->status_view = widget_alloc();

    view_dispatcher_add_view(app->dispatcher, VIEW_MENU, submenu_get_view(app->menu));
    view_dispatcher_add_view(app->dispatcher, VIEW_TEXT, text_input_get_view(app->text_input));
    view_dispatcher_add_view(app->dispatcher, VIEW_CODE, widget_get_view(app->code_view));
    view_dispatcher_add_view(app->dispatcher, VIEW_STATUS, widget_get_view(app->status_view));
    view_dispatcher_set_event_callback_context(app->dispatcher, app);
    view_dispatcher_set_navigation_event_callback(app->dispatcher, navigation_callback);
    view_dispatcher_set_tick_event_callback(app->dispatcher, tick_callback, 1000);

    app->gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->dispatcher, app->gui, ViewDispatcherTypeFullscreen);
}

static void lockbox_ui_deinit(LockboxApp* app) {
    if(app->dispatcher) {
        view_dispatcher_remove_view(app->dispatcher, VIEW_MENU);
        view_dispatcher_remove_view(app->dispatcher, VIEW_TEXT);
        view_dispatcher_remove_view(app->dispatcher, VIEW_CODE);
        view_dispatcher_remove_view(app->dispatcher, VIEW_STATUS);
    }

    if(app->status_view) widget_free(app->status_view);
    if(app->code_view) widget_free(app->code_view);
    if(app->text_input) text_input_free(app->text_input);
    if(app->menu) submenu_free(app->menu);
    if(app->dispatcher) view_dispatcher_free(app->dispatcher);
    if(app->gui) furi_record_close(RECORD_GUI);

    app->status_view = NULL;
    app->code_view = NULL;
    app->text_input = NULL;
    app->menu = NULL;
    app->dispatcher = NULL;
    app->gui = NULL;
}

int32_t lockbox_app(void* p) {
    UNUSED(p);
    LockboxApp* app = malloc(sizeof(LockboxApp));
    furi_check(app);
    memset(app, 0, sizeof(LockboxApp));
    app->storage = furi_record_open(RECORD_STORAGE);

    lockbox_ui_init(app);
    if(storage_file_exists(app->storage, ENCRYPTED_FILE)) {
        if(load_encrypted(app)) set_password_callback(app, unlock_done, "Enter LOCKBOX PIN");
        else status_show(app, "LOCKBOX", "Encrypted file is damaged");
    } else {
        if(!load_legacy_accounts(app)) status_show(app, "LOCKBOX", "Legacy data could not be read");
        else begin_create(app);
    }

    while(true) {
        view_dispatcher_run(app->dispatcher);
        if(!app->launch_u2f) break;

        app->launch_u2f = false;
        lockbox_ui_deinit(app);

        /* Run the real USB HID FIDO/U2F implementation inside this FAP. */
        (void)zerofido_main(NULL);

        /*
         * Re-lock LOCKBOX after returning from the security-key module.
         * Keep the encrypted blob, but wipe the decrypted accounts and key.
         */
        memset(app->accounts, 0, sizeof(app->accounts));
        memset(app->key, 0, sizeof(app->key));
        memset(app->password, 0, sizeof(app->password));
        memset(app->first_password, 0, sizeof(app->first_password));
        app->count = 0;
        app->showing_code = false;

        lockbox_ui_init(app);
        if(load_encrypted(app)) {
            set_password_callback(app, unlock_done, "Enter LOCKBOX PIN");
        } else {
            status_show(app, "LOCKBOX", "Could not reload encrypted vault");
        }
    }

    lockbox_ui_deinit(app);
    furi_record_close(RECORD_STORAGE);
    memset(app, 0, sizeof(LockboxApp));
    free(app);
    return 0;
}
