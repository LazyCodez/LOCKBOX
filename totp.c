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
    /* The message schedule contains HMAC-derived material. */
    volatile uint32_t* wipe = w;
    for(size_t i=0;i<COUNT_OF(w);i++) wipe[i]=0;
}
static void init(Sha1* s){memset(s,0,sizeof(*s));s->h[0]=0x67452301U;s->h[1]=0xEFCDAB89U;s->h[2]=0x98BADCFEU;s->h[3]=0x10325476U;s->h[4]=0xC3D2E1F0U;}
static void update(Sha1* s,const uint8_t* p,size_t n){s->bits+=(uint64_t)n*8U;while(n){size_t z=64U-s->used;if(z>n)z=n;memcpy(s->block+s->used,p,z);s->used+=z;p+=z;n-=z;if(s->used==64U){transform(s,s->block);s->used=0;}}}
static void finish(Sha1* s,uint8_t out[20]){uint64_t bits=s->bits;uint8_t pad[64]={0x80};size_t n=s->used<56U?56U-s->used:120U-s->used;update(s,pad,n);uint8_t len[8];for(size_t i=0;i<8;i++)len[7U-i]=(uint8_t)(bits>>(i*8U));update(s,len,8);for(size_t i=0;i<5;i++){out[i*4]=(uint8_t)(s->h[i]>>24);out[i*4+1]=(uint8_t)(s->h[i]>>16);out[i*4+2]=(uint8_t)(s->h[i]>>8);out[i*4+3]=(uint8_t)s->h[i];}memset(s,0,sizeof(*s));}
static void hmac(const uint8_t* key,size_t kn,const uint8_t* data,size_t n,uint8_t out[20]){uint8_t k[64]={0},inner[20],ip[64],op[64];if(kn>64){Sha1 x;init(&x);update(&x,key,kn);finish(&x,k);kn=20;}else if(kn)memcpy(k,key,kn);for(size_t i=0;i<64;i++){ip[i]=k[i]^0x36U;op[i]=k[i]^0x5cU;}Sha1 x;init(&x);update(&x,ip,64);update(&x,data,n);finish(&x,inner);init(&x);update(&x,op,64);update(&x,inner,20);finish(&x,out);memset(k,0,64);memset(inner,0,20);memset(ip,0,64);memset(op,0,64);}
bool lockbox_base32_decode(const char* in,uint8_t* out,size_t cap,size_t* outlen) {
    if(outlen) *outlen=0;
    if(!in || !out || !outlen) return false;

    uint32_t buf=0;
    unsigned bits=0;
    size_t n=0;
    size_t symbols=0;
    size_t padding=0;
    bool pad=false;

    for(const char* p=in;*p;p++) {
        unsigned char ch=(unsigned char)*p;
        if(ch==' ' || ch=='-' || ch=='\\t') continue;
        if(ch=='=') {
            pad=true;
            padding++;
            continue;
        }
        if(pad) return false;

        if(ch>='a' && ch<='z') ch=(unsigned char)(ch-'a'+'A');
        unsigned value;
        if(ch>='A' && ch<='Z') value=ch-'A';
        else if(ch>='2' && ch<='7') value=ch-'2'+26U;
        else return false;

        symbols++;
        buf=(buf<<5)|value;
        bits+=5;
        if(bits>=8) {
            bits-=8;
            if(n>=cap) return false;
            out[n++]=(uint8_t)(buf>>bits);
        }
    }

    /* RFC 4648 permits only these symbol counts and matching optional padding. */
    size_t expected_padding;
    switch(symbols%8U) {
    case 0: expected_padding=0; break;
    case 2: expected_padding=6; break;
    case 4: expected_padding=4; break;
    case 5: expected_padding=3; break;
    case 7: expected_padding=1; break;
    default:
        memset(out,0,n);
        return false;
    }

    if(symbols==0 || (padding && (padding!=expected_padding ||
       ((symbols+padding)%8U)!=0))) {
        memset(out,0,n);
        return false;
    }
    if(bits && (buf&((1U<<bits)-1U))) {
        memset(out,0,n);
        return false;
    }

    *outlen=n;
    return true;
}

bool lockbox_totp_generate(const uint8_t* key,size_t kn,uint64_t t,char out[7]){if(!key||!kn||!out)return false;uint64_t ctr=t/30U;uint8_t msg[8],digest[20];for(size_t i=0;i<8;i++)msg[7U-i]=(uint8_t)(ctr>>(i*8U));hmac(key,kn,msg,8,digest);unsigned o=digest[19]&15U;uint32_t bin=((uint32_t)(digest[o]&127U)<<24)|((uint32_t)digest[o+1]<<16)|((uint32_t)digest[o+2]<<8)|digest[o+3];uint32_t code=bin%1000000U;for(int i=5;i>=0;i--){out[i]=(char)('0'+code%10U);code/=10U;}out[6]='\0';memset(digest,0,sizeof(digest));return true;}
