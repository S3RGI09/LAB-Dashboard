#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#define DISCOVERY_PORT 39001
#define MAX_LINE 4096
#define HEARTBEAT_INTERVAL 10
#define CONNECT_TIMEOUT_SEC 5
static volatile sig_atomic_t running = 1;
static void stop_agent(int sig) { (void)sig; running = 0; }

static int load_or_create_id(char *out, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || !*home) return -1;
    char dir[512], path[640];
    if (snprintf(dir,sizeof(dir),"%s/.config",home) >= (int)sizeof(dir)) return -1;
    if (mkdir(dir,0700)<0 && errno!=EEXIST) return -1;
    if (snprintf(dir,sizeof(dir),"%s/.config/lab-control-center",home) >= (int)sizeof(dir)) return -1;
    if (mkdir(dir,0700)<0 && errno!=EEXIST) return -1;
    if (snprintf(path,sizeof(path),"%s/agent-id",dir) >= (int)sizeof(path)) return -1;
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    if(fd>=0){ssize_t n=read(fd,out,cap-1);close(fd);if(n>0){out[n]='\0';out[strcspn(out,"\r\n")]='\0';if(*out)return 0;}}
    unsigned char b[16]; fd=open("/dev/urandom",O_RDONLY|O_CLOEXEC); if(fd<0)return -1;
    size_t got=0;while(got<sizeof(b)){ssize_t n=read(fd,b+got,sizeof(b)-got);if(n<0&&errno==EINTR)continue;if(n<=0){close(fd);return -1;}got+=(size_t)n;}close(fd);
    int n=snprintf(out,cap,"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
    if(n<0||(size_t)n>=cap)return -1;
    fd=open(path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);if(fd<0)return -1;
    size_t len=strlen(out),off=0;while(off<len){ssize_t w=write(fd,out+off,len-off);if(w<0&&errno==EINTR)continue;if(w<=0){close(fd);return -1;}off+=(size_t)w;}close(fd);return 0;
}
static int discover_server(char *ip,size_t ip_len,int *port_out){
    int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)return -1;
    struct sockaddr_in local={0};local.sin_family=AF_INET;local.sin_port=htons(DISCOVERY_PORT);local.sin_addr.s_addr=htonl(INADDR_ANY);
    if(bind(fd,(struct sockaddr*)&local,sizeof(local))<0){close(fd);return -1;}
    struct timeval tv={.tv_sec=2,.tv_usec=0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    char buf[128];while(running){struct sockaddr_in from={0};socklen_t fl=sizeof(from);ssize_t n=recvfrom(fd,buf,sizeof(buf)-1,0,(struct sockaddr*)&from,&fl);
        if(n<0){if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)continue;close(fd);return -1;}
        buf[n]='\0';int p=0;char extra=0;if(sscanf(buf,"LABC2_DISCOVERY:%d%c",&p,&extra)==1&&p>0&&p<=65535){if(inet_ntop(AF_INET,&from.sin_addr,ip,ip_len)){*port_out=p;close(fd);return 0;}}
    }close(fd);return -1;
}
static int connect_server(const char *ip,int port){char service[16];snprintf(service,sizeof(service),"%d",port);struct addrinfo hints={0},*res=NULL;hints.ai_family=AF_INET;hints.ai_socktype=SOCK_STREAM;if(getaddrinfo(ip,service,&hints,&res)!=0)return -1;
    int fd=-1;for(struct addrinfo *p=res;p;p=p->ai_next){fd=socket(p->ai_family,p->ai_socktype,p->ai_protocol);if(fd<0)continue;struct timeval tv={.tv_sec=CONNECT_TIMEOUT_SEC};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));if(connect(fd,p->ai_addr,p->ai_addrlen)==0)break;close(fd);fd=-1;}freeaddrinfo(res);return fd;
}
static int send_all(int fd,const char *data,size_t len){while(len){ssize_t n=send(fd,data,len,MSG_NOSIGNAL);if(n<0&&errno==EINTR)continue;if(n<=0)return -1;data+=n;len-=(size_t)n;}return 0;}
static int send_message(int fd,const char *type,const char *id,const char *token,const char *hostname,const char *os,const char *arch){char line[MAX_LINE];int n;
    if(strcmp(type,"REGISTER")==0)n=snprintf(line,sizeof(line),"{\"type\":\"REGISTER\",\"id\":\"%s\",\"token\":\"%s\",\"hostname\":\"%s\",\"os\":\"%s\",\"arch\":\"%s\"}\n",id,token,hostname,os,arch);
    else n=snprintf(line,sizeof(line),"{\"type\":\"HEARTBEAT\",\"id\":\"%s\",\"token\":\"%s\"}\n",id,token);
    if(n<0||(size_t)n>=sizeof(line)) return -1;
    return send_all(fd,line,(size_t)n);
}
static int receive_line(int fd,char *out,size_t cap){size_t used=0;while(used+1<cap){char c;ssize_t n=recv(fd,&c,1,0);if(n<0&&errno==EINTR)continue;if(n<=0)return -1;if(c=='\n'){out[used]='\0';return 0;}if(c!='\r')out[used++]=c;}return -1;}
static int expect_ack(int fd,const char *expected){char response[MAX_LINE];if(receive_line(fd,response,sizeof(response))!=0)return -1;char needle[80];snprintf(needle,sizeof(needle),"\"type\":\"%s\"",expected);return strstr(response,needle)?0:-1;}
int main(void){
    const char *token=getenv("LAB_SHARED_TOKEN");if(!token||strlen(token)<24||strpbrk(token,"\"\\\r\n")){fprintf(stderr,"Set LAB_SHARED_TOKEN to a 24+ character secret without quotes or backslashes.\n");return 2;}
    signal(SIGINT,stop_agent);signal(SIGTERM,stop_agent);signal(SIGPIPE,SIG_IGN);
    char id[80];if(load_or_create_id(id,sizeof(id))!=0){fprintf(stderr,"Could not load or create the persistent agent ID.\n");return 1;}
    struct utsname u;if(uname(&u)!=0){perror("uname");return 1;}char hostname[256]="unknown";if(gethostname(hostname,sizeof(hostname)-1)!=0)strcpy(hostname,"unknown");
    for(size_t i=0;hostname[i];i++){unsigned char c=(unsigned char)hostname[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'))hostname[i]='_';}
    while(running){char ip[INET_ADDRSTRLEN]={0};int port=0;printf("Discovering LAB server on the local network...\n");fflush(stdout);if(discover_server(ip,sizeof(ip),&port)!=0)continue;
        int fd=connect_server(ip,port);if(fd<0){fprintf(stderr,"Unable to connect to discovered server.\n");sleep(3);continue;}printf("Discovered server at %s:%d\n",ip,port);
        if(send_message(fd,"REGISTER",id,token,hostname,u.sysname,u.machine)!=0||expect_ack(fd,"REGISTER_ACK")!=0){fprintf(stderr,"Registration failed. Check the shared token and server.\n");close(fd);sleep(3);continue;}
        printf("Registered successfully as %s\n",id);
        while(running){for(int i=0;i<HEARTBEAT_INTERVAL&&running;i++)sleep(1);if(!running)break;if(send_message(fd,"HEARTBEAT",id,token,NULL,NULL,NULL)!=0||expect_ack(fd,"HEARTBEAT_ACK")!=0)break;}
        close(fd);if(running)printf("Connection lost. Returning to LAN discovery.\n");
    }printf("Agent stopped.\n");return 0;
}
