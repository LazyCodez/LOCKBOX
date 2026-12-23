#include <furi.h>
#include <gui/gui.h>
#include <gui/view_port.h>
#include <input/input.h>

typedef struct {
    FuriMessageQueue* input_queue;
    bool running;
} LockboxApp;

static void lockbox_draw_callback(Canvas* canvas, void* context) {
    UNUSED(context);
    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 13, AlignCenter, AlignBottom, "LOCKBOX");
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, 64, 29, AlignCenter, AlignBottom, "Authenticator");
    canvas_draw_line(canvas, 8, 34, 119, 34);
    canvas_draw_str(canvas, 8, 48, "TOTP");
    canvas_draw_str(canvas, 8, 59, "Setup is being built");
    canvas_draw_str(canvas, 8, 73, "Back: exit");
}

static void lockbox_input_callback(InputEvent* event, void* context) {
    LockboxApp* app = context;
    furi_message_queue_put(app->input_queue, event, 0);
}

int32_t lockbox_app(void* p) {
    UNUSED(p);
    LockboxApp app = {
        .input_queue = furi_message_queue_alloc(8, sizeof(InputEvent)),
        .running = true,
    };

    ViewPort* view_port = view_port_alloc();
    view_port_draw_callback_set(view_port, lockbox_draw_callback, &app);
    view_port_input_callback_set(view_port, lockbox_input_callback, &app);

    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, view_port, GuiLayer fullscreen);

    while(app.running) {
        InputEvent event;
        if(furi_message_queue_get(app.input_queue, &event, FuriWaitForever) == FuriStatusOk) {
            if(event.type == InputTypeShort && event.key == InputKeyBack) {
                app.running = false;
            }
        }
    }

    gui_remove_view_port(gui, view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(view_port);
    furi_message_queue_free(app.input_queue);
    return 0;
}
