#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_usb.h>
#include <furi_hal_usb_hid.h>
#include <furi_hal_bt.h>
#include <bt/bt_service/bt.h>
#include <extra_profiles/hid_profile.h>
#include <usb_hid.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/view.h>
#include <gui/canvas.h>
#include <gui/modules/widget.h>
#include <storage/storage.h>
#include <input/input.h>
#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include "totp.h"
#include "lockbox_crypto.h"

/* ZeroFIDO is linked into this FAP as a private library. */
extern int32_t zerofido_main(void* p);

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
#define VIEW_ENTRY_MENU 4
#define MENU_ADD_TOTP 0
#define MENU_ADD_PASSWORD 1
#define MENU_ADD_COMBO 2
#define MENU_BLUETOOTH 3
#define MENU_U2F 4
#define MENU_ACCOUNT_BASE 5
#define ENTRY_TOTP 0
#define ENTRY_PASSWORD 1
#define ENTRY_COMBO 2
#define PASSWORD_LEN 32
#define PLAIN_MAX (MAX_ACCOUNTS * (LABEL_LEN + USERNAME_LEN + SAVED_PASSWORD_LEN + SECRET_LEN + 4))
#define BLOB_HEADER 53
#define BLOB_MAX (BLOB_HEADER + PLAIN_MAX)
#define FORMAT_MAGIC "LOCKBX1"

typedef struct LockboxKeyboard LockboxKeyboard;
typedef void (*LockboxKeyboardCallback)(void*);
typedef struct { char label[LABEL_LEN]; char username[USERNAME_LEN]; char saved_password[SAVED_PASSWORD_LEN]; char secret[SECRET_LEN]; } Account;
typedef enum { GateUnlock, GateCreate, GateConfirm } GateMode;
typedef struct {
    ViewDispatcher* dispatcher;
    Gui* gui;
    Submenu* menu;
    Submenu* entry_menu;
    LockboxKeyboard* text_input;
    Widget* code_view;
    Widget* status_view;
    Storage* storage;
    Bt* bt;
    FuriHalBleProfileBase* ble_hid_profile;
    bool ble_connected;
    Account accounts[MAX_ACCOUNTS];
    size_t count, selected;
    char label_buffer[LABEL_LEN], secret_buffer[SECRET_LEN];
    char username_buffer[USERNAME_LEN], saved_password_buffer[SAVED_PASSWORD_LEN];
    uint8_t entry_kind;
    bool password_revealed;
    char password[PASSWORD_LEN], first_password[PASSWORD_LEN];
    uint8_t key[LOCKBOX_KEY_SIZE];
    uint8_t salt[LOCKBOX_SALT_SIZE];
    uint8_t* blob;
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
static void username_done(void* context);
static void saved_password_done(void* context);
static void finish_entry(LockboxApp* app);
static bool bluetooth_keyboard_start(LockboxApp* app);
static void bluetooth_keyboard_stop(LockboxApp* app);
static bool type_text_over_bluetooth(LockboxApp* app,const char* value);
static void change_password_done(void* context);
static void entry_menu_callback(void* context,InputType type,uint32_t index);


#define KB_SPACE ((char)1)
#define KB_DELETE ((char)2)
#define KB_PAGE ((char)3)
#define KB_SAVE ((char)4)
typedef struct {
 const char* header; char* buffer; size_t buffer_size; size_t minimum_length;
 LockboxKeyboardCallback callback; void* callback_context;
 uint8_t row; uint8_t column; bool clear_on_first; bool symbols; bool uppercase;
} LockboxKeyboardModel;
struct LockboxKeyboard { View* view; };
static const char keyboard_alpha[40] = {
'q','w','e','r','t','y','u','i','o','p',
'a','s','d','f','g','h','j','k','l','0',
'z','x','c','v','b','n','m','1','2','3',
'4','5','6','7','8','9',KB_PAGE,KB_SPACE,KB_DELETE,KB_SAVE
};
static const char keyboard_symbols[40] = {
33,64,35,36,37,94,38,42,40,41,
45,95,61,43,91,93,123,125,59,58,
39,34,44,46,60,62,63,47,92,126,
58,96,43,61,95,45,KB_PAGE,KB_SPACE,KB_DELETE,KB_SAVE
};
static char keyboard_key_at(const LockboxKeyboardModel* m,uint8_t row,uint8_t col) {
 return m->symbols?keyboard_symbols[row*10+col]:keyboard_alpha[row*10+col];
}
static void keyboard_insert(LockboxKeyboardModel* m,char value) {
 size_t n=strlen(m->buffer);
 if(m->clear_on_first){n=0;m->buffer[0]='\0';m->clear_on_first=false;}
 if(n+1<m->buffer_size){m->buffer[n]=value;m->buffer[n+1]='\0';}
}
static void keyboard_draw(Canvas* c,void* model) {
 LockboxKeyboardModel* m=model;
 canvas_clear(c);canvas_set_color(c,ColorBlack);canvas_set_font(c,FontSecondary);
 canvas_draw_str(c,2,7,m->header?m->header:"Enter text");
 canvas_draw_str(c,99,7,m->symbols?"SYM":"ABC");
 canvas_draw_frame(c,1,10,126,13);
 const char* value=m->buffer?m->buffer:"";size_t n=strlen(value);
 size_t start=n>19?n-19:0;char preview[21];strlcpy(preview,value+start,sizeof(preview));
 canvas_set_font(c,FontPrimary);canvas_draw_str(c,4,20,preview);canvas_set_font(c,FontKeyboard);
 for(uint8_t row=0;row<4;row++)for(uint8_t col=0;col<10;col++){
  uint8_t x=2+col*12,y=29+row*9;char key=keyboard_key_at(m,row,col);
  bool selected=m->row==row&&m->column==col;
  if(selected){canvas_set_color(c,ColorBlack);canvas_draw_box(c,x,y,10,9);canvas_set_color(c,ColorWhite);}
  else canvas_set_color(c,ColorBlack);
  if(key==KB_PAGE)canvas_draw_str(c,x+2,y+7,"#");
  else if(key==KB_SPACE)canvas_draw_line(c,x+2,y+5,x+8,y+5);
  else if(key==KB_DELETE)canvas_draw_str(c,x+2,y+7,"<");
  else if(key==KB_SAVE)canvas_draw_str(c,x+2,y+7,">");
  else canvas_draw_glyph(c,x+2,y+7,m->uppercase?(char)toupper((unsigned char)key):key);
 }
 canvas_set_color(c,ColorBlack);
}
static bool keyboard_input(InputEvent* event,void* context) {
    LockboxKeyboard* keyboard=context;
    View* view=keyboard->view;
    LockboxKeyboardCallback submit_callback=NULL;
    void* submit_context=NULL;
    bool handled=true;
    bool redraw=false;
    bool submit=false;

    LockboxKeyboardModel* m=view_get_model(view);
    if(event->type==InputTypeShort || event->type==InputTypeRepeat) {
        switch(event->key) {
        case InputKeyUp:
            if(m->row>0) m->row--;
            redraw=true;
            break;
        case InputKeyDown:
            if(m->row<3) m->row++;
            redraw=true;
            break;
        case InputKeyLeft:
            m->column=m->column==0?9:m->column-1;
            redraw=true;
            break;
        case InputKeyRight:
            m->column=(m->column+1)%10;
            redraw=true;
            break;
        case InputKeyOk:
            if(event->type==InputTypeRepeat) break;
            {
                char key=keyboard_key_at(m,m->row,m->column);
                if(key==KB_PAGE) {
                    m->symbols=!m->symbols;
                    m->uppercase=false;
                } else if(key==KB_SPACE) {
                    keyboard_insert(m,' ');
                } else if(key==KB_DELETE) {
                    size_t n=strlen(m->buffer);
                    if(n) m->buffer[n-1]='\0';
                    m->clear_on_first=false;
                } else if(key==KB_SAVE) {
                    if(m->callback && strlen(m->buffer)>=m->minimum_length) {
                        submit_callback=m->callback;
                        submit_context=m->callback_context;
                        submit=true;
                    }
                } else {
                    keyboard_insert(m,m->uppercase?(char)toupper((unsigned char)key):key);
                }
            }
            redraw=true;
            break;
        case InputKeyBack:
            handled=false;
            break;
        default:
            break;
        }
    } else if(event->type==InputTypeLong) {
        if(event->key==InputKeyOk) {
            m->uppercase=!m->uppercase;
            redraw=true;
        } else if(event->key==InputKeyLeft) {
            m->symbols=!m->symbols;
            m->uppercase=false;
            redraw=true;
        } else if(event->key==InputKeyBack) {
            if(m->buffer) memset(m->buffer,0,m->buffer_size);
            m->clear_on_first=false;
            redraw=true;
        }
    }

    /* Always release the locking view model before changing views or invoking callbacks. */
    view_commit_model(view,redraw);
    if(submit && submit_callback) submit_callback(submit_context);
    return handled;
}
static LockboxKeyboard* lockbox_keyboard_alloc(void){
 LockboxKeyboard* k=malloc(sizeof(LockboxKeyboard));furi_check(k);k->view=view_alloc();
 view_set_context(k->view,k);view_allocate_model(k->view,ViewModelTypeLocking,sizeof(LockboxKeyboardModel));
 view_set_draw_callback(k->view,keyboard_draw);view_set_input_callback(k->view,keyboard_input);return k;
}
static void lockbox_keyboard_free(LockboxKeyboard* k){if(k){view_free(k->view);free(k);}}
static View* lockbox_keyboard_get_view(LockboxKeyboard* k){return k->view;}
static void lockbox_keyboard_reset(LockboxKeyboard* k){
 with_view_model(k->view,LockboxKeyboardModel * m,{
  m->header="";m->buffer=NULL;m->buffer_size=0;m->minimum_length=1;
  m->callback=NULL;m->callback_context=NULL;m->row=0;m->column=0;
  m->clear_on_first=false;m->symbols=false;m->uppercase=false;
 },true);
}
static void lockbox_keyboard_set_header_text(LockboxKeyboard* k,const char* header){
 with_view_model(k->view,LockboxKeyboardModel * m,{m->header=header;},true);
}
static void lockbox_keyboard_set_minimum_length(LockboxKeyboard* k,size_t length){
 with_view_model(k->view,LockboxKeyboardModel * m,{m->minimum_length=length;},true);
}
static void lockbox_keyboard_set_result_callback(LockboxKeyboard* k,LockboxKeyboardCallback callback,void* context,char* buffer,size_t size,bool clear){
 with_view_model(k->view,LockboxKeyboardModel * m,{
  m->callback=callback;m->callback_context=context;m->buffer=buffer;m->buffer_size=size;
  m->clear_on_first=clear;m->row=0;m->column=0;m->symbols=false;m->uppercase=false;
 },true);
}

static bool account_valid(const char* secret) {
    uint8_t decoded[40]; size_t n=0;
    bool ok=lockbox_base32_decode(secret,decoded,sizeof(decoded),&n);
    memset(decoded,0,sizeof(decoded));
    return ok;
}

static bool parse_accounts(LockboxApp* app,const char* plain,size_t length) {
    app->count=0;
    size_t used=0;
    char line[LABEL_LEN+USERNAME_LEN+SAVED_PASSWORD_LEN+SECRET_LEN+5];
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
    memcpy(blob+7,app->salt,LOCKBOX_SALT_SIZE);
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
    if(ok) { memcpy(app->salt,blob+7,LOCKBOX_SALT_SIZE); }
    memset(plain,0,sizeof(plain)); memset(blob,0,sizeof(blob));
    return ok;
}

static bool load_encrypted(LockboxApp* app) {
    File* file=storage_file_alloc(app->storage);
    bool ok=storage_file_open(file,ENCRYPTED_FILE,FSAM_READ,FSOM_OPEN_EXISTING);
    uint64_t size=ok?storage_file_size(file):0;
    if(!ok || size<53 || size>BLOB_MAX) ok=false;
    if(ok) {
        uint8_t* loaded_blob=malloc((size_t)size);
        if(!loaded_blob) ok=false;
        else {
            app->blob_length=storage_file_read(file,loaded_blob,(size_t)size);
            ok=app->blob_length==(size_t)size && memcmp(loaded_blob,FORMAT_MAGIC,7)==0;
            if(ok) {
                if(app->blob) { memset(app->blob,0,app->blob_length); free(app->blob); }
                app->blob=loaded_blob;
                memcpy(app->salt,app->blob+7,LOCKBOX_SALT_SIZE);
            } else {
                memset(loaded_blob,0,(size_t)size);
                free(loaded_blob);
            }
        }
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
    if(!app->status_view) {
        app->status_view = widget_alloc();
        view_dispatcher_add_view(app->dispatcher, VIEW_STATUS, widget_get_view(app->status_view));
    }
    widget_reset(app->status_view);
    widget_add_string_element(app->status_view,64,16,AlignCenter,AlignCenter,FontPrimary,title);
    widget_add_string_element(app->status_view,64,34,AlignCenter,AlignCenter,FontSecondary,message);
    widget_add_string_element(app->status_view,64,56,AlignCenter,AlignCenter,FontSecondary,"Back to continue");
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_STATUS);
}

static void code_refresh(LockboxApp* app);

/* Map characters for a UK Windows keyboard. The firmware's
 * HID_ASCII_TO_KEY table assumes a US layout, where shifted 3 is '#'.
 * On UK layouts shifted 3 is '£'; '#' is the dedicated HID usage 0x32. */
static uint16_t lockbox_uk_ascii_to_key(char ch) {
    switch(ch) {
    case '#': return 0x32; /* Non-US hash/tilde key, unshifted on UK layout */
    case '~': return 0x32 | KEY_MOD_LEFT_SHIFT;
    case '"': return HID_KEYBOARD_2 | KEY_MOD_LEFT_SHIFT;
    case '@': return HID_KEYBOARD_APOSTROPHE | KEY_MOD_LEFT_SHIFT;
    case '\\': return 0x64; /* Non-US backslash key */
    case '|': return 0x64 | KEY_MOD_LEFT_SHIFT;
    case '\'': return HID_KEYBOARD_APOSTROPHE;
    default: return HID_ASCII_TO_KEY(ch);
    }
}

static bool type_text_over_usb(const char* value) {
    FuriHalUsbHidConfig config = {
        .vid = 0x046D, .pid = 0xC529,
        .manuf = "Flipper Devices", .product = "LOCKBOX Keyboard"
    };
    if(!furi_hal_usb_set_config(&usb_hid,&config)) return false;
    furi_delay_ms(1200);
    bool typed=furi_hal_hid_is_connected();
    if(typed) {
        for(const char* p=value; *p; p++) {
            uint16_t key=lockbox_uk_ascii_to_key(*p);
            if(key==HID_KEYBOARD_NONE) { typed=false; continue; }
            if(!furi_hal_hid_kb_press(key)) { typed=false; break; }
            furi_delay_ms(12);
            furi_hal_hid_kb_release(key);
            furi_delay_ms(12);
        }
        furi_hal_hid_kb_release_all();
    }
    furi_delay_ms(100);
    furi_hal_usb_set_config(NULL,NULL);
    return typed;
}

static void bluetooth_status_changed(BtStatus status,void* context) {
    LockboxApp* app=context;
    app->ble_connected=(status==BtStatusConnected);
}

static bool bluetooth_keyboard_start(LockboxApp* app) {
    if(app->ble_hid_profile) return true;
    app->bt=furi_record_open(RECORD_BT);
    bt_disconnect(app->bt);
    furi_delay_ms(200);
    storage_common_mkdir(app->storage,DATA_DIR);
    bt_keys_storage_set_storage_path(app->bt,APP_DATA_PATH(".bt_hid.keys"));
    app->ble_hid_profile=bt_profile_start(app->bt,ble_profile_hid,NULL);
    if(!app->ble_hid_profile) {
        bt_keys_storage_set_default_path(app->bt);
        furi_record_close(RECORD_BT);
        app->bt=NULL;
        return false;
    }
    app->ble_connected=false;
    bt_set_status_changed_callback(app->bt,bluetooth_status_changed,app);
    furi_hal_bt_start_advertising();
    return true;
}

static void bluetooth_keyboard_stop(LockboxApp* app) {
    if(!app->bt || !app->ble_hid_profile) return;
    bt_set_status_changed_callback(app->bt,NULL,NULL);
    ble_profile_hid_kb_release_all(app->ble_hid_profile);
    bt_disconnect(app->bt);
    furi_delay_ms(200);
    bt_keys_storage_set_default_path(app->bt);
    bt_profile_restore_default(app->bt);
    furi_record_close(RECORD_BT);
    app->bt=NULL;
    app->ble_hid_profile=NULL;
    app->ble_connected=false;
}

static bool type_text_over_bluetooth(LockboxApp* app,const char* value) {
    if(!app->ble_hid_profile || !app->ble_connected) return false;
    bool typed=true;
    for(const char* p=value;*p;p++) {
        uint16_t key=lockbox_uk_ascii_to_key(*p);
        if(key==HID_KEYBOARD_NONE) { typed=false; continue; }
        if(!ble_profile_hid_kb_press(app->ble_hid_profile,key)) { typed=false; break; }
        furi_delay_ms(15);
        if(!ble_profile_hid_kb_release(app->ble_hid_profile,key)) { typed=false; break; }
        furi_delay_ms(15);
    }
    ble_profile_hid_kb_release_all(app->ble_hid_profile);
    return typed;
}

static void detail_button_callback(GuiButtonType button, InputType type, void* context) {
    LockboxApp* app=context;
    if(type!=InputTypeShort || app->selected>=app->count) return;
    Account* a=&app->accounts[app->selected];
    if(button==GuiButtonTypeLeft) {
        app->password_revealed=!app->password_revealed;
        code_refresh(app);
    } else if(button==GuiButtonTypeCenter && a->username[0]) {
        bool ok;
        if(app->ble_hid_profile) {
            ok=type_text_over_bluetooth(app,a->username);
            status_show(app,"LOCKBOX",ok?"Username typed over BLE":
                        (app->ble_connected?"Bluetooth typing failed":"Pair Bluetooth keyboard first"));
        } else {
            ok=type_text_over_usb(a->username);
            status_show(app,"LOCKBOX",ok?"Username typed":"USB keyboard unavailable");
        }
    } else if(button==GuiButtonTypeRight && a->saved_password[0]) {
        bool ok;
        if(app->ble_hid_profile) {
            ok=type_text_over_bluetooth(app,a->saved_password);
            status_show(app,"LOCKBOX",ok?"Password typed over BLE":
                        (app->ble_connected?"Bluetooth typing failed":"Pair Bluetooth keyboard first"));
        } else {
            ok=type_text_over_usb(a->saved_password);
            status_show(app,"LOCKBOX",ok?"Password typed":"USB keyboard unavailable");
        }
    }
}

static void code_refresh(LockboxApp* app) {
    if(!app->showing_code || app->selected>=app->count) return;
    uint8_t decoded[40]; size_t decoded_length=0; char code[7]="------";
    if(lockbox_base32_decode(app->accounts[app->selected].secret,decoded,sizeof(decoded),&decoded_length))
        lockbox_totp_generate(decoded,decoded_length,furi_hal_rtc_get_timestamp(),code);
    memset(decoded,0,sizeof(decoded));
    Account* a=&app->accounts[app->selected];
    widget_reset(app->code_view);
    widget_add_string_element(app->code_view,64,7,AlignCenter,AlignCenter,FontPrimary,a->label);
    if(a->username[0]) {
        char userline[64]; snprintf(userline,sizeof(userline),"User: %.24s",a->username);
        widget_add_string_element(app->code_view,2,18,AlignLeft,AlignCenter,FontSecondary,userline);
    }
    if(a->saved_password[0]) {
        char passline[32];
        if(app->password_revealed) snprintf(passline,sizeof(passline),"Pass: %.24s",a->saved_password);
        else snprintf(passline,sizeof(passline),"Pass: ********");
        widget_add_string_element(app->code_view,2,29,AlignLeft,AlignCenter,FontSecondary,passline);
    }
    if(a->secret[0]) {
        widget_add_string_element(app->code_view,64,39,AlignCenter,AlignCenter,FontBigNumbers,code);
        uint32_t now=furi_hal_rtc_get_timestamp();
        char timer[24]; snprintf(timer,sizeof(timer),"%lu s",(unsigned long)(30U-(now%30U)));
        widget_add_string_element(app->code_view,64,49,AlignCenter,AlignCenter,FontSecondary,timer);
    } else {
        widget_add_string_element(app->code_view,64,44,AlignCenter,AlignCenter,FontSecondary,"Password only");
    }
    if(a->saved_password[0])
        widget_add_button_element(app->code_view,GuiButtonTypeLeft,app->password_revealed?"Hide":"Reveal",detail_button_callback,app);
    if(a->username[0])
        widget_add_button_element(app->code_view,GuiButtonTypeCenter,"Type user",detail_button_callback,app);
    if(a->saved_password[0])
        widget_add_button_element(app->code_view,GuiButtonTypeRight,"Type pass",detail_button_callback,app);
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

static void set_password_callback(LockboxApp* app,LockboxKeyboardCallback callback,const char* title) {
    memset(app->password,0,sizeof(app->password));
    lockbox_keyboard_reset(app->text_input);
    lockbox_keyboard_set_header_text(app->text_input,title);
    lockbox_keyboard_set_minimum_length(app->text_input,8);
    lockbox_keyboard_set_result_callback(app->text_input,callback,app,app->password,sizeof(app->password),true);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
}

static void unlock_done(void* context) {
    LockboxApp* app=context;
    if(!lockbox_derive_key(app->password,strlen(app->password),app->salt,app->key) ||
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
    memcpy(app->salt,salt,sizeof(salt));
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

static bool field_safe(const char* value) {
    for(const char* p=value; *p; p++) {
        if(*p=='|' || *p=='\n' || *p=='\r') return false;
    }
    return true;
}

static void finish_entry(LockboxApp* app) {
    if(app->count>=MAX_ACCOUNTS) { status_show(app,"LOCKBOX","Vault is full"); return; }
    Account* a=&app->accounts[app->count];
    memset(a,0,sizeof(*a));
    strlcpy(a->label,app->label_buffer,sizeof(a->label));
    strlcpy(a->username,app->username_buffer,sizeof(a->username));
    strlcpy(a->saved_password,app->saved_password_buffer,sizeof(a->saved_password));
    strlcpy(a->secret,app->secret_buffer,sizeof(a->secret));
    if((!a->saved_password[0] && !a->secret[0]) ||
       (a->secret[0] && !account_valid(a->secret))) {
        memset(a,0,sizeof(*a)); status_show(app,"LOCKBOX","Invalid entry data"); return;
    }
    app->count++;
    if(!save_accounts(app)) {
        app->count--; memset(a,0,sizeof(*a));
        status_show(app,"LOCKBOX","Could not save encrypted data"); return;
    }
    memset(app->username_buffer,0,sizeof(app->username_buffer));
    memset(app->saved_password_buffer,0,sizeof(app->saved_password_buffer));
    memset(app->secret_buffer,0,sizeof(app->secret_buffer));
    menu_rebuild(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
}

static void label_done(void* context) {
    LockboxApp* app=context;
    if(!app->label_buffer[0] || !field_safe(app->label_buffer)) {
        status_show(app,"LOCKBOX","Invalid account name"); return;
    }
    app->username_buffer[0]='\0';
    app->saved_password_buffer[0]='\0';
    app->secret_buffer[0]='\0';
    if(app->entry_kind==ENTRY_TOTP) {
        lockbox_keyboard_reset(app->text_input);
        lockbox_keyboard_set_header_text(app->text_input,"Base32 setup key");
        lockbox_keyboard_set_result_callback(app->text_input,secret_done,app,app->secret_buffer,sizeof(app->secret_buffer),true);
    } else {
        lockbox_keyboard_reset(app->text_input);
        lockbox_keyboard_set_minimum_length(app->text_input,0);
        lockbox_keyboard_set_header_text(app->text_input,"Username (optional)");
        lockbox_keyboard_set_result_callback(app->text_input,username_done,app,app->username_buffer,sizeof(app->username_buffer),true);
    }
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
}

static void username_done(void* context) {
    LockboxApp* app=context;
    if(!field_safe(app->username_buffer)) { status_show(app,"LOCKBOX","Invalid username"); return; }
    lockbox_keyboard_reset(app->text_input);
    lockbox_keyboard_set_minimum_length(app->text_input,1);
    lockbox_keyboard_set_header_text(app->text_input,"Password");
    lockbox_keyboard_set_result_callback(app->text_input,saved_password_done,app,app->saved_password_buffer,sizeof(app->saved_password_buffer),true);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
}

static void saved_password_done(void* context) {
    LockboxApp* app=context;
    if(!app->saved_password_buffer[0] || !field_safe(app->saved_password_buffer)) {
        status_show(app,"LOCKBOX","Invalid password"); return;
    }
    if(app->entry_kind==ENTRY_COMBO) {
        lockbox_keyboard_reset(app->text_input);
        lockbox_keyboard_set_minimum_length(app->text_input,1);
        lockbox_keyboard_set_header_text(app->text_input,"Base32 setup key");
        lockbox_keyboard_set_result_callback(app->text_input,secret_done,app,app->secret_buffer,sizeof(app->secret_buffer),true);
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
    } else finish_entry(app);
}

static void secret_done(void* context) {
    LockboxApp* app=context;
    if(!account_valid(app->secret_buffer)) {
        status_show(app,"LOCKBOX","Invalid authenticator key"); return;
    }
    finish_entry(app);
}

static void launch_u2f(LockboxApp* app) {
    bluetooth_keyboard_stop(app);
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
    if(index==MENU_BLUETOOTH) {
        if(type!=InputTypeShort) return;
        if(app->ble_hid_profile) {
            bluetooth_keyboard_stop(app);
            status_show(app,"LOCKBOX","Bluetooth keyboard disconnected");
        } else if(bluetooth_keyboard_start(app)) {
            status_show(app,"Bluetooth keyboard","Pair with Control [Flipper name]");
        } else {
            status_show(app,"LOCKBOX","Could not start Bluetooth");
        }
        menu_rebuild(app);
        return;
    }
    if(index==MENU_U2F) {
        if(type==InputTypeShort) launch_u2f(app);
        return;
    }
    if(index<=MENU_ADD_COMBO) {
        if(type!=InputTypeShort || app->count>=MAX_ACCOUNTS) return;
        app->entry_kind=(uint8_t)(index==MENU_ADD_TOTP?ENTRY_TOTP:(index==MENU_ADD_PASSWORD?ENTRY_PASSWORD:ENTRY_COMBO));
        app->label_buffer[0]='\0';
        lockbox_keyboard_reset(app->text_input);
        lockbox_keyboard_set_minimum_length(app->text_input,1);
        lockbox_keyboard_set_header_text(app->text_input,"Account name");
        lockbox_keyboard_set_result_callback(app->text_input,label_done,app,app->label_buffer,sizeof(app->label_buffer),true);
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
        return;
    }
    size_t account=index-MENU_ACCOUNT_BASE;
    if(account>=app->count || type!=InputTypeShort) return;
    app->selected=account;
    submenu_reset(app->entry_menu);
    submenu_set_header(app->entry_menu,app->accounts[account].label);
    submenu_add_item_ex(app->entry_menu,"View account",0,entry_menu_callback,app);
    submenu_add_item_ex(app->entry_menu,"Add / change password",1,entry_menu_callback,app);
    submenu_add_item_ex(app->entry_menu,"Delete account",2,entry_menu_callback,app);
    submenu_add_item_ex(app->entry_menu,"Back",3,entry_menu_callback,app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_ENTRY_MENU);
}

static void entry_menu_callback(void* context,InputType type,uint32_t index) {
    LockboxApp* app=context;
    if(type!=InputTypeShort || app->selected>=app->count) return;
    if(index==0) {
        show_code(app,app->selected);
    } else if(index==1) {
        memset(app->saved_password_buffer,0,sizeof(app->saved_password_buffer));
        lockbox_keyboard_reset(app->text_input);
        lockbox_keyboard_set_minimum_length(app->text_input,1);
        lockbox_keyboard_set_header_text(app->text_input,"New saved password");
        lockbox_keyboard_set_result_callback(app->text_input,change_password_done,app,
                                             app->saved_password_buffer,sizeof(app->saved_password_buffer),true);
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
    } else if(index==2) {
        for(size_t i=app->selected;i+1<app->count;i++) app->accounts[i]=app->accounts[i+1];
        app->count--;
        memset(&app->accounts[app->count],0,sizeof(Account));
        if(!save_accounts(app)) {
            status_show(app,"LOCKBOX","Could not delete account");
            return;
        }
        menu_rebuild(app);
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
    } else {
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
    }
}

static void change_password_done(void* context) {
    LockboxApp* app=context;
    if(app->selected>=app->count || !app->saved_password_buffer[0] ||
       !field_safe(app->saved_password_buffer)) {
        status_show(app,"LOCKBOX","Invalid password");
        return;
    }
    Account* account=&app->accounts[app->selected];
    char previous[SAVED_PASSWORD_LEN];
    strlcpy(previous,account->saved_password,sizeof(previous));
    strlcpy(account->saved_password,app->saved_password_buffer,sizeof(account->saved_password));
    if(!save_accounts(app)) {
        strlcpy(account->saved_password,previous,sizeof(account->saved_password));
        memset(previous,0,sizeof(previous));
        memset(app->saved_password_buffer,0,sizeof(app->saved_password_buffer));
        status_show(app,"LOCKBOX","Could not save new password");
        return;
    }
    memset(previous,0,sizeof(previous));
    memset(app->saved_password_buffer,0,sizeof(app->saved_password_buffer));
    menu_rebuild(app);
    show_code(app,app->selected);
}

static void menu_rebuild(LockboxApp* app) {
    submenu_reset(app->menu);
    submenu_set_header(app->menu,"LOCKBOX");
    submenu_add_item_ex(app->menu,"+ Add 2FA only",MENU_ADD_TOTP,menu_callback,app);
    submenu_add_item_ex(app->menu,"+ Add password",MENU_ADD_PASSWORD,menu_callback,app);
    submenu_add_item_ex(app->menu,"+ Add password + 2FA",MENU_ADD_COMBO,menu_callback,app);
    submenu_add_item_ex(app->menu,app->ble_hid_profile?"Disconnect Bluetooth keyboard":"Connect Bluetooth keyboard",
                        MENU_BLUETOOTH,menu_callback,app);
    submenu_add_item_ex(app->menu,"U2F Security Key",MENU_U2F,menu_callback,app);
    for(size_t i=0;i<app->count;i++)
        submenu_add_item_ex(app->menu,app->accounts[i].label,(uint32_t)i+MENU_ACCOUNT_BASE,menu_callback,app);
}

static void show_code(LockboxApp* app,size_t index) {
    if(!app->code_view) {
        app->code_view = widget_alloc();
        view_dispatcher_add_view(app->dispatcher, VIEW_CODE, widget_get_view(app->code_view));
    }
    app->selected=index; app->showing_code=true; app->password_revealed=false; code_refresh(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_CODE);
}

static void lockbox_ui_init(LockboxApp* app) {
    app->dispatcher = view_dispatcher_alloc();
    app->menu = submenu_alloc();
    app->entry_menu = submenu_alloc();
    app->text_input = lockbox_keyboard_alloc();

    /* Detail and status widgets are allocated only when first needed. */
    view_dispatcher_add_view(app->dispatcher, VIEW_MENU, submenu_get_view(app->menu));
    view_dispatcher_add_view(app->dispatcher, VIEW_ENTRY_MENU, submenu_get_view(app->entry_menu));
    view_dispatcher_add_view(app->dispatcher, VIEW_TEXT, lockbox_keyboard_get_view(app->text_input));
    view_dispatcher_set_event_callback_context(app->dispatcher, app);
    view_dispatcher_set_navigation_event_callback(app->dispatcher, navigation_callback);
    view_dispatcher_set_tick_event_callback(app->dispatcher, tick_callback, 1000);

    app->gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->dispatcher, app->gui, ViewDispatcherTypeFullscreen);
}

static void lockbox_ui_deinit(LockboxApp* app) {
    bluetooth_keyboard_stop(app);
    if(app->dispatcher) {
        view_dispatcher_remove_view(app->dispatcher, VIEW_MENU);
        view_dispatcher_remove_view(app->dispatcher, VIEW_ENTRY_MENU);
        view_dispatcher_remove_view(app->dispatcher, VIEW_TEXT);
        if(app->code_view) view_dispatcher_remove_view(app->dispatcher, VIEW_CODE);
        if(app->status_view) view_dispatcher_remove_view(app->dispatcher, VIEW_STATUS);
    }

    if(app->status_view) widget_free(app->status_view);
    if(app->code_view) widget_free(app->code_view);
    if(app->text_input) lockbox_keyboard_free(app->text_input);
    if(app->entry_menu) submenu_free(app->entry_menu);
    if(app->menu) submenu_free(app->menu);
    if(app->dispatcher) view_dispatcher_free(app->dispatcher);
    if(app->gui) furi_record_close(RECORD_GUI);

    app->status_view = NULL;
    app->code_view = NULL;
    app->text_input = NULL;
    app->menu = NULL;
    app->entry_menu = NULL;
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

        /*
         * The password-manager data model is larger than the original TOTP
         * app. Release the entire LOCKBOX allocation before starting FIDO so
         * ZeroFIDO gets the largest possible heap. The encrypted vault stays
         * on storage and is reopened only after FIDO exits.
         */
        app->launch_u2f = false;
        lockbox_ui_deinit(app);
        if(app->blob) { memset(app->blob,0,app->blob_length); free(app->blob); }
        memset(app, 0, sizeof(LockboxApp));
        furi_record_close(RECORD_STORAGE);
        free(app);

        /* Run the real USB HID FIDO/U2F implementation inside this FAP. */
        (void)zerofido_main(NULL);

        /* Recreate LOCKBOX in a locked state after the FIDO module exits. */
        app = malloc(sizeof(LockboxApp));
        furi_check(app);
        memset(app, 0, sizeof(LockboxApp));
        app->storage = furi_record_open(RECORD_STORAGE);
        lockbox_ui_init(app);
        if(load_encrypted(app)) {
            set_password_callback(app, unlock_done, "Enter LOCKBOX PIN");
        } else {
            status_show(app, "LOCKBOX", "Could not reload encrypted vault");
        }
    }

    lockbox_ui_deinit(app);
    furi_record_close(RECORD_STORAGE);
    if(app->blob) { memset(app->blob,0,app->blob_length); free(app->blob); }
    memset(app, 0, sizeof(LockboxApp));
    free(app);
    return 0;
}
