#include <stdint.h>

/* Keep the ZeroFIDO entry point in its own FAP so LOCKBOX does not load
 * the FIDO implementation into memory during normal password-manager use. */
extern int32_t zerofido_main(void* context);

int32_t lockbox_u2f_app(void* context) {
    return zerofido_main(context);
}
