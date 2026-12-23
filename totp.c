#include "totp.h"
#include <string.h>

/* Compact SHA-1/HMAC implementation for the RFC 6238 TOTP primitive. */
typedef struct { uint32_t h[5]; uint64_t bits; uint8_t block[64]; size_t used; } Sha1;
static uint32_t rol32(uint32_t x, unsigned n) { return (x << n) | (x >> (32U-n)); }
static void transform(Sha1* s, const uint8_t b[64]) {
    uint32_t w[80];
    for(size_t i=0;i<16;i++){size_t j=i*4;w[i]=((uint32_t)b[j]<<24)|((uint32_t)b[j+1]<<16)|((uint32_t)b[j+2]<<8)|b[j+3];}
    for(size_t i=16;i<80;i++) w[i]=rol32(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    uint32_t a=s->h[0],c=s->h[2],d=s->h[3],e=s->h[4],bb=s->h[1];
    for(size_t i=0;i<80;i++){uint32_t f,k;if(i<20){f=(bb&c)|((~bb)&d);k=0x5A827999U;}else if(i<40){f=bb^c^d;k=0x6ED9EBA1U;}else if(i<60){f=(bb&c)|(bb&d)|(c&d);k=0x8F1BBCDCU;}else{f=bb^c^d;k=0xCA62C1D6U;}uint32_t t=rol32(a,5)+f+e+k+w[i];e=d;d=c;c=rol32(bb,30);bb=a;a=t;}
    s->h[0]+=a;s->h[1]+=bb;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;
}
static void init(Sha1* s){memset(s,0,sizeof(*s));s->h[0]=0x67452301U;s->h[1]=0xEFCDAB89U;s->h[2]=0x98BADCFEU;s->h[3]=0x10325476U;s->h[4]=0xC3D2E1F0U;}
static void update(Sha1* s,const uint8_t* p,size_t n){s->bits+=(uint64_t)n*8U;while(n){size_t z=64U-s->used;if(z>n)z=n;memcpy(s->block+s->used,p,z);s->used+=z;p+=z;n-=z;if(s->used==64U){transform(s,s->block);s->used=0;}}}
static void finish(Sha1* s,uint8_t out[20]){uint64_t bits=s->bits;uint8_t pad[64]={0x80};size_t n=s->used<56U?56U-s->used:120U-s->used;update(s,pad,n);uint8_t len[8];for(size_t i=0;i<8;i++)len[7U-i]=(uint8_t)(bits>>(i*8U));update(s,len,8);for(size_t i=0;i<5;i++){out[i*4]=(uint8_t)(s->h[i]>>24);out[i*4+1]=(uint8_t)(s->h[i]>>16);out[i*4+2]=(uint8_t)(s->h[i]>>8);out[i*4+3]=(uint8_t)s->h[i];}memset(s,0,sizeof(*s));}
static void hmac(const uint8_t* key,size_t kn,const uint8_t* data,size_t n,uint8_t out[20]){uint8_t k[64]={0},inner[20],ip[64],op[64];if(kn>64){Sha1 x;init(&x);update(&x,key,kn);finish(&x,k);kn=20;}else if(kn)memcpy(k,key,kn);for(size_t i=0;i<64;i++){ip[i]=k[i]^0x36U;op[i]=k[i]^0x5cU;}Sha1 x;init(&x);update(&x,ip,64);update(&x,data,n);finish(&x,inner);init(&x);update(&x,op,64);update(&x,inner,20);finish(&x,out);memset(k,0,64);memset(inner,0,20);memset(ip,0,64);memset(op,0,64);}
bool lockbox_base32_decode(const char* in,uint8_t* out,size_t cap,size_t* outlen){if(!in||!out||!outlen)return false;uint32_t buf=0;unsigned bits=0;size_t n=0;bool pad=false;for(const char*p=in;*p;p++){unsigned char c=(unsigned char)*p;if(c==' '||c=='-'||c=='\t')continue;if(c=='='){pad=true;continue;}if(pad)return false;if(c>='a'&&c<='z')c=(unsigned char)(c-'a'+'A');unsigned v;if(c>='A'&&c<='Z')v=c-'A';else if(c>='2'&&c<='7')v=c-'2'+26U;else return false;buf=(buf<<5)|v;bits+=5;if(bits>=8){bits-=8;if(n>=cap)return false;out[n++]=(uint8_t)(buf>>bits);}}if(n==0||(bits&&(buf&((1U<<bits)-1U))))return false;*outlen=n;return true;}
bool lockbox_totp_generate(const uint8_t* key,size_t kn,uint64_t t,char out[7]){if(!key||!kn||!out)return false;uint64_t ctr=t/30U;uint8_t msg[8],digest[20];for(size_t i=0;i<8;i++)msg[7U-i]=(uint8_t)(ctr>>(i*8U));hmac(key,kn,msg,8,digest);unsigned o=digest[19]&15U;uint32_t bin=((uint32_t)(digest[o]&127U)<<24)|((uint32_t)digest[o+1]<<16)|((uint32_t)digest[o+2]<<8)|digest[o+3];uint32_t code=bin%1000000U;for(int i=5;i>=0;i--){out[i]=(char)('0'+code%10U);code/=10U;}out[6]='\0';memset(digest,0,sizeof(digest));return true;}


/* RFC 6238 SHA-1 test vector plus a known RFC 4648 Base32 decoding vector.
 * Uses public test data only; never reads or changes the user's vault. */
bool lockbox_totp_self_test(void) {
    static const char test_base32[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    static const uint8_t expected_key[] = "12345678901234567890";
    uint8_t decoded[20] = {0};
    size_t decoded_length = 0;
    char code[7] = {0};
    bool decoded_ok = lockbox_base32_decode(
        test_base32, decoded, sizeof(decoded), &decoded_length);
    bool key_ok = decoded_ok &&
        decoded_length == sizeof(expected_key) - 1U &&
        memcmp(decoded, expected_key, sizeof(expected_key) - 1U) == 0;
    bool code_ok = key_ok &&
        lockbox_totp_generate(decoded, decoded_length, 59U, code) &&
        strcmp(code, "287082") == 0;
    memset(decoded, 0, sizeof(decoded));
    memset(code, 0, sizeof(code));
    return key_ok && code_ok;
}
