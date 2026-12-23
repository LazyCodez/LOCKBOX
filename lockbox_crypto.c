#include "lockbox_crypto.h"
#include <furi_hal.h>
#include <string.h>

#define PBKDF2_ITERATIONS 100000U

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t used;
} Sha256;

static const uint32_t k[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32U - n)); }

static void sha256_transform(Sha256* s, const uint8_t block[64]) {
    uint32_t w[64];
    for(size_t i=0;i<16;i++) {
        size_t j=i*4;
        w[i]=((uint32_t)block[j]<<24)|((uint32_t)block[j+1]<<16)|
             ((uint32_t)block[j+2]<<8)|block[j+3];
    }
    for(size_t i=16;i<64;i++) {
        uint32_t a=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
        uint32_t b=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+a+w[i-7]+b;
    }
    uint32_t a=s->state[0],b=s->state[1],c=s->state[2],d=s->state[3];
    uint32_t e=s->state[4],f=s->state[5],g=s->state[6],h=s->state[7];
    for(size_t i=0;i<64;i++) {
        uint32_t s1=rotr(e,6)^rotr(e,11)^rotr(e,25);
        uint32_t ch=(e&f)^(~e&g);
        uint32_t t1=h+s1+ch+k[i]+w[i];
        uint32_t s0=rotr(a,2)^rotr(a,13)^rotr(a,22);
        uint32_t maj=(a&b)^(a&c)^(b&c);
        uint32_t t2=s0+maj;
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    s->state[0]+=a;s->state[1]+=b;s->state[2]+=c;s->state[3]+=d;
    s->state[4]+=e;s->state[5]+=f;s->state[6]+=g;s->state[7]+=h;
    memset(w,0,sizeof(w));
}

static void sha256_init(Sha256* s) {
    static const uint32_t initial[8]={
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    memcpy(s->state,initial,sizeof(initial));
    s->bit_count=0;s->used=0;memset(s->block,0,sizeof(s->block));
}

static void sha256_update(Sha256* s,const uint8_t* data,size_t length) {
    s->bit_count+=(uint64_t)length*8U;
    while(length) {
        size_t n=64U-s->used;if(n>length)n=length;
        memcpy(s->block+s->used,data,n);s->used+=n;data+=n;length-=n;
        if(s->used==64U){sha256_transform(s,s->block);s->used=0;}
    }
}

static void sha256_final(Sha256* s,uint8_t out[32]) {
    uint64_t bits=s->bit_count;
    uint8_t pad[64]={0x80};
    size_t n=s->used<56U?56U-s->used:120U-s->used;
    sha256_update(s,pad,n);
    uint8_t len[8];
    for(size_t i=0;i<8;i++)len[7U-i]=(uint8_t)(bits>>(i*8U));
    sha256_update(s,len,8);
    for(size_t i=0;i<8;i++) {
        out[i*4]=(uint8_t)(s->state[i]>>24);
        out[i*4+1]=(uint8_t)(s->state[i]>>16);
        out[i*4+2]=(uint8_t)(s->state[i]>>8);
        out[i*4+3]=(uint8_t)s->state[i];
    }
    memset(s,0,sizeof(*s));
}

typedef struct {
    Sha256 inner_base;
    Sha256 outer_base;
} HmacSha256;

static void hmac_sha256_init(HmacSha256* h,const uint8_t* key,size_t key_len) {
    uint8_t k0[64]={0},ipad[64],opad[64];
    if(key_len>64) {
        Sha256 t;sha256_init(&t);sha256_update(&t,key,key_len);sha256_final(&t,k0);
    } else if(key_len) memcpy(k0,key,key_len);
    for(size_t i=0;i<64;i++){ipad[i]=k0[i]^0x36U;opad[i]=k0[i]^0x5cU;}
    sha256_init(&h->inner_base);sha256_update(&h->inner_base,ipad,64);
    sha256_init(&h->outer_base);sha256_update(&h->outer_base,opad,64);
    memset(k0,0,sizeof(k0));memset(ipad,0,sizeof(ipad));memset(opad,0,sizeof(opad));
}

static void hmac_sha256_run(
    const HmacSha256* h,const uint8_t* data,size_t data_len,uint8_t out[32]) {
    uint8_t inner[32];
    Sha256 s=h->inner_base;
    sha256_update(&s,data,data_len);sha256_final(&s,inner);
    s=h->outer_base;sha256_update(&s,inner,sizeof(inner));sha256_final(&s,out);
    memset(inner,0,sizeof(inner));
}

static void hmac_sha256(
    const uint8_t* key,size_t key_len,const uint8_t* data,size_t data_len,uint8_t out[32]) {
    HmacSha256 h;
    hmac_sha256_init(&h,key,key_len);
    hmac_sha256_run(&h,data,data_len,out);
    memset(&h,0,sizeof(h));
}

static void pbkdf2_block(
    const char* password,size_t password_len,const uint8_t* salt,size_t salt_len,
    uint32_t block_index,uint8_t out[32]) {
    uint8_t input[LOCKBOX_SALT_SIZE+4],u[32],acc[32];
    memcpy(input,salt,salt_len);
    input[salt_len]=(uint8_t)(block_index>>24);
    input[salt_len+1]=(uint8_t)(block_index>>16);
    input[salt_len+2]=(uint8_t)(block_index>>8);
    input[salt_len+3]=(uint8_t)block_index;
    HmacSha256 h;
    hmac_sha256_init(&h,(const uint8_t*)password,password_len);
    hmac_sha256_run(&h,input,salt_len+4,u);
    memcpy(acc,u,32);
    for(uint32_t i=1;i<PBKDF2_ITERATIONS;i++) {
        hmac_sha256_run(&h,u,32,u);
        for(size_t j=0;j<32;j++)acc[j]^=u[j];
    }
    memcpy(out,acc,32);
    memset(&h,0,sizeof(h));memset(input,0,sizeof(input));
    memset(u,0,sizeof(u));memset(acc,0,sizeof(acc));
}

bool lockbox_derive_key(
    const char* password,size_t password_length,
    const uint8_t salt[LOCKBOX_SALT_SIZE],uint8_t key[LOCKBOX_KEY_SIZE]) {
    if(!password||password_length<8||!salt||!key)return false;
    pbkdf2_block(password,password_length,salt,LOCKBOX_SALT_SIZE,1,key);
    return true;
}

bool lockbox_encrypt(
    const uint8_t key[LOCKBOX_KEY_SIZE],const uint8_t nonce[LOCKBOX_NONCE_SIZE],
    const uint8_t* plaintext,uint8_t* ciphertext,size_t length,uint8_t tag[LOCKBOX_TAG_SIZE]) {
    if(!key||!nonce||(!plaintext&&length)||(!ciphertext&&length)||!tag)return false;
    return furi_hal_crypto_gcm_encrypt_and_tag(
        key,nonce,(const uint8_t*)"LOCKBOX1",8,plaintext,ciphertext,length,tag)==FuriHalCryptoGCMStateOk;
}

bool lockbox_decrypt(
    const uint8_t key[LOCKBOX_KEY_SIZE],const uint8_t nonce[LOCKBOX_NONCE_SIZE],
    const uint8_t* ciphertext,uint8_t* plaintext,size_t length,const uint8_t tag[LOCKBOX_TAG_SIZE]) {
    if(!key||!nonce||(!ciphertext&&length)||(!plaintext&&length)||!tag)return false;
    return furi_hal_crypto_gcm_decrypt_and_verify(
        key,nonce,(const uint8_t*)"LOCKBOX1",8,ciphertext,plaintext,length,tag)==FuriHalCryptoGCMStateOk;
}

void lockbox_random(uint8_t* output,size_t length) {
    if(output&&length)furi_hal_random_fill_buf(output,(uint32_t)length);
}
