#include <furi.h>
#include <furi_hal.h>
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

#define MAX_ACCOUNTS 12
#define LABEL_LEN 25
#define SECRET_LEN 65
#define DATA_DIR "/ext/apps_data/lockbox"
#define DATA_FILE DATA_DIR "/accounts.txt"
#define VIEW_MENU 0
#define VIEW_TEXT 1
#define VIEW_CODE 2
#define MENU_ADD 0

typedef struct { char label[LABEL_LEN]; char secret[SECRET_LEN]; } Account;
typedef struct {
    ViewDispatcher* dispatcher;
    Submenu* menu;
    TextInput* text_input;
    Widget* code_view;
    Storage* storage;
    Account accounts[MAX_ACCOUNTS];
    size_t count, selected;
    char label_buffer[LABEL_LEN], secret_buffer[SECRET_LEN];
    bool showing_code;
} LockboxApp;

static void menu_rebuild(LockboxApp* app);
static void show_code(LockboxApp* app, size_t index);
static void secret_done(void* context);

static bool account_valid(const char* secret) {
    uint8_t key[40]; size_t n=0;
    bool ok=lockbox_base32_decode(secret,key,sizeof(key),&n);
    memset(key,0,sizeof(key));
    return ok;
}

static void save_accounts(LockboxApp* app) {
    storage_simply_mkdir(app->storage, DATA_DIR);
    File* file=storage_file_alloc(app->storage);
    if(storage_file_open(file,DATA_FILE,FS_AccessModeWrite,FS_OpenModeCreateAlways)) {
        for(size_t i=0;i<app->count;i++) {
            storage_file_write(file,app->accounts[i].label,strlen(app->accounts[i].label));
            storage_file_write(file,"|",1);
            storage_file_write(file,app->accounts[i].secret,strlen(app->accounts[i].secret));
            storage_file_write(file,"\n",1);
        }
        storage_file_sync(file);
    }
    storage_file_close(file);
    storage_file_free(file);
}

static void load_accounts(LockboxApp* app) {
    File* file=storage_file_alloc(app->storage);
    if(storage_file_open(file,DATA_FILE,FS_AccessModeRead,FS_OpenModeOpenExisting)) {
        char line[LABEL_LEN+SECRET_LEN+4]; size_t used=0; uint8_t ch;
        while(app->count<MAX_ACCOUNTS && storage_file_read(file,&ch,1)==1) {
            if(ch=='\n' || used>=sizeof(line)-1) {
                line[used]='\0'; char* sep=strchr(line,'|');
                if(sep) { *sep++='\0'; if(strlen(line)<LABEL_LEN && strlen(sep)<SECRET_LEN && account_valid(sep)) {
                    strlcpy(app->accounts[app->count].label,line,LABEL_LEN);
                    strlcpy(app->accounts[app->count].secret,sep,SECRET_LEN); app->count++;
                }}
                used=0;
            } else if(ch!='\r') line[used++]=(char)ch;
        }
        if(used && app->count<MAX_ACCOUNTS) {
            line[used]='\0'; char* sep=strchr(line,'|');
            if(sep) { *sep++='\0'; if(strlen(line)<LABEL_LEN && strlen(sep)<SECRET_LEN && account_valid(sep)) {
                strlcpy(app->accounts[app->count].label,line,LABEL_LEN);
                strlcpy(app->accounts[app->count].secret,sep,SECRET_LEN); app->count++;
            }}
        }
    }
    storage_file_close(file); storage_file_free(file);
}

static void code_refresh(LockboxApp* app) {
    if(!app->showing_code || app->selected>=app->count) return;
    uint8_t key[40]; size_t key_length=0; char code[7]="------";
    if(lockbox_base32_decode(app->accounts[app->selected].secret,key,sizeof(key),&key_length)) {
        lockbox_totp_generate(key,key_length,furi_hal_rtc_get_timestamp(),code);
    }
    memset(key,0,sizeof(key));
    widget_reset(app->code_view);
    widget_add_string_element(app->code_view,64,12,AlignCenter,AlignBottom,FontPrimary,app->accounts[app->selected].label);
    widget_add_string_element(app->code_view,64,39,AlignCenter,AlignCenter,FontBig,code);
    uint32_t now=furi_hal_rtc_get_timestamp();
    char timer[24]; snprintf(timer,sizeof(timer),"Refresh in %lu s",(unsigned long)(30U-(now%30U)));
    widget_add_string_element(app->code_view,64,58,AlignCenter,AlignCenter,FontSecondary,timer);
    widget_add_string_element(app->code_view,64,75,AlignCenter,AlignCenter,FontSecondary,"Back to accounts");
}

static void tick_callback(void* context) {
    LockboxApp* app=context;
    if(app->showing_code) code_refresh(app);
}

static bool navigation_callback(void* context) {
    LockboxApp* app=context;
    if(app->showing_code) {
        app->showing_code=false;
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
        return true;
    }
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
    return true;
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
        app->count++; save_accounts(app);
    }
    memset(app->secret_buffer,0,sizeof(app->secret_buffer));
    menu_rebuild(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
}

static void menu_callback(void* context, InputType type, uint32_t index) {
    LockboxApp* app=context;
    if(index==MENU_ADD) {
        if(type!=InputTypeShort || app->count>=MAX_ACCOUNTS) return;
        app->label_buffer[0]='\0';
        text_input_reset(app->text_input);
        text_input_set_header_text(app->text_input,"Account name");
        text_input_set_result_callback(app->text_input,label_done,app,app->label_buffer,sizeof(app->label_buffer),true);
        view_dispatcher_switch_to_view(app->dispatcher,VIEW_TEXT);
        return;
    }
    size_t account=index-1;
    if(account>=app->count) return;
    if(type==InputTypeLong) {
        for(size_t i=account;i+1<app->count;i++) app->accounts[i]=app->accounts[i+1];
        app->count--; save_accounts(app); menu_rebuild(app);
    } else if(type==InputTypeShort) show_code(app,account);
}

static void menu_rebuild(LockboxApp* app) {
    submenu_reset(app->menu);
    submenu_set_header(app->menu,"LOCKBOX Authenticator");
    submenu_add_item_ex(app->menu,"+ Add account",MENU_ADD,menu_callback,app);
    for(size_t i=0;i<app->count;i++) submenu_add_item_ex(app->menu,app->accounts[i].label,(uint32_t)i+1,menu_callback,app);
}

static void show_code(LockboxApp* app,size_t index) {
    app->selected=index; app->showing_code=true; code_refresh(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_CODE);
}

int32_t lockbox_app(void* p) {
    UNUSED(p);
    LockboxApp* app=malloc(sizeof(LockboxApp));
    furi_check(app);
    memset(app,0,sizeof(LockboxApp));
    app->storage=furi_record_open(RECORD_STORAGE);
    load_accounts(app);
    app->dispatcher=view_dispatcher_alloc();
    app->menu=submenu_alloc();
    app->text_input=text_input_alloc();
    app->code_view=widget_alloc();
    view_dispatcher_add_view(app->dispatcher,VIEW_MENU,submenu_get_view(app->menu));
    view_dispatcher_add_view(app->dispatcher,VIEW_TEXT,text_input_get_view(app->text_input));
    view_dispatcher_add_view(app->dispatcher,VIEW_CODE,widget_get_view(app->code_view));
    view_dispatcher_set_event_callback_context(app->dispatcher,app);
    view_dispatcher_set_navigation_event_callback(app->dispatcher,navigation_callback);
    view_dispatcher_set_tick_event_callback(app->dispatcher,tick_callback,1000);
    Gui* gui=furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->dispatcher,gui,ViewDispatcherTypeFullscreen);
    menu_rebuild(app);
    view_dispatcher_switch_to_view(app->dispatcher,VIEW_MENU);
    view_dispatcher_run(app->dispatcher);
    view_dispatcher_remove_view(app->dispatcher,VIEW_MENU);
    view_dispatcher_remove_view(app->dispatcher,VIEW_TEXT);
    view_dispatcher_remove_view(app->dispatcher,VIEW_CODE);
    widget_free(app->code_view); text_input_free(app->text_input); submenu_free(app->menu);
    view_dispatcher_free(app->dispatcher);
    furi_record_close(RECORD_GUI); furi_record_close(RECORD_STORAGE);
    memset(app,0,sizeof(LockboxApp)); free(app);
    return 0;
}
