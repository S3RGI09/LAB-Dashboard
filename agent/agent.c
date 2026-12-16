#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define DISCOVERY_PORT 39001
#define MAX_LINE 4096
#define HEARTBEAT_INTERVAL 3
#define CONNECT_TIMEOUT_SEC 5
static volatile sig_atomic_t running = 1;
static void stop_agent(int sig) { (void)sig; running = 0; }

static int load_or_create_id(char *out, size_t cap) {
    const char *home=getenv("HOME"); if(!home||!*home)return -1;
    char dir[512],path[640];
    if(snprintf(dir,sizeof(dir),"%s/.config",home)>=(int)sizeof(dir))return -1;
    if(mkdir(dir,0700)<0&&errno!=EEXIST)return -1;
    if(snprintf(dir,sizeof(dir),"%s/.config/lab-control-center",home)>=(int)sizeof(dir))return -1;
    if(mkdir(dir,0700)<0&&errno!=EEXIST)return -1;
    if(snprintf(path,sizeof(path),"%s/agent-id",dir)>=(int)sizeof(path))return -1;
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    if(fd>=0){ssize_t n=read(fd,out,cap-1);close(fd);if(n>0){out[n]='\0';out[strcspn(out,"\r\n")]='\0';if(*out)return 0;}}
    unsigned char b[16];fd=open("/dev/urandom",O_RDONLY|O_CLOEXEC);if(fd<0)return -1;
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
static int connect_server(const char *ip,int port){
    char service[16];snprintf(service,sizeof(service),"%d",port);struct addrinfo hints={0},*res=NULL;hints.ai_family=AF_INET;hints.ai_socktype=SOCK_STREAM;
    if(getaddrinfo(ip,service,&hints,&res)!=0)return -1;
    int fd=-1;
    for(struct addrinfo *p=res;p;p=p->ai_next){
        fd=socket(p->ai_family,p->ai_socktype,p->ai_protocol);
        if(fd<0)continue;
        struct timeval tv={.tv_sec=CONNECT_TIMEOUT_SEC};
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        if(connect(fd,p->ai_addr,p->ai_addrlen)==0)break;
        close(fd);
        fd=-1;
    }
    freeaddrinfo(res);
    return fd;
}
static int send_all(int fd,const char *data,size_t len){while(len){ssize_t n=send(fd,data,len,MSG_NOSIGNAL);if(n<0&&errno==EINTR)continue;if(n<=0)return -1;data+=n;len-=(size_t)n;}return 0;}
static int receive_line(int fd,char *out,size_t cap){size_t used=0;while(used+1<cap){char c;ssize_t n=recv(fd,&c,1,0);if(n<0&&errno==EINTR)continue;if(n<=0)return -1;if(c=='\n'){out[used]='\0';return 0;}if(c!='\r')out[used++]=c;}return -1;}
static int json_field(const char *json,const char *key,char *out,size_t cap){
    char needle[64];snprintf(needle,sizeof(needle),"\"%s\":\"",key);const char *p=strstr(json,needle);if(!p)return -1;p+=strlen(needle);size_t n=0;
    while(*p&&*p!='"'&&n+1<cap){if(*p=='\\'&&p[1])p++;out[n++]=*p++;}out[n]='\0';return (*p=='"')?0:-1;
}
static int expect_ack(int fd,const char *expected,char *response,size_t cap){
    if(receive_line(fd,response,cap)!=0)return -1;
    char needle[80];
    snprintf(needle,sizeof(needle),"\"type\":\"%s\"",expected);
    return strstr(response,needle)?0:-1;
}
static void json_escape(const char *in,char *out,size_t cap){
    size_t n=0;for(;*in&&n+2<cap;in++){unsigned char c=(unsigned char)*in;if(c=='"'||c=='\\'){out[n++]='\\';out[n++]=(char)c;}else if(c=='\n'){out[n++]='\\';out[n++]='n';}else if(c=='\r'){out[n++]='\\';out[n++]='r';}else if(c>=32){out[n++]=(char)c;}}out[n]='\0';
}
static int valid_target(const char *s) {
 size_t n=strlen(s); if(!n||n>253)return 0;
 for(size_t i=0;i<n;i++){unsigned char c=(unsigned char)s[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return 0;}return 1;
}
static int run_network_tool(const char *action,const char *target,char *out,size_t cap){
 if(!valid_target(target)){snprintf(out,cap,"Enter a valid hostname or IPv4 address.");return -1;}
 struct addrinfo hints={0},*res=NULL;hints.ai_family=AF_INET;
 if(getaddrinfo(target,NULL,&hints,&res)!=0){snprintf(out,cap,"Could not resolve %s.",target);return -1;}
 char ip[INET_ADDRSTRLEN]="unknown";if(res)inet_ntop(AF_INET,&((struct sockaddr_in*)res->ai_addr)->sin_addr,ip,sizeof(ip));if(res)freeaddrinfo(res);
 char cmd[512];if(strcmp(action,"ping")==0)snprintf(cmd,sizeof(cmd),"ping -n -c 4 -W 2 -- %s 2>&1",target);else snprintf(cmd,sizeof(cmd),"traceroute -n -m 12 -w 1 -q 1 -- %s 2>&1",target);
 FILE *p=popen(cmd,"r");if(!p){snprintf(out,cap,"Could not start network tool. Install ping or traceroute.");return -1;}
 size_t used=(size_t)snprintf(out,cap,"TARGET  %s (%s)\nTEST    %s\n\n",target,ip,action);char line[256];
 while(used+2<cap&&fgets(line,sizeof(line),p)){size_t n=strlen(line);if(n>cap-used-1)n=cap-used-1;memcpy(out+used,line,n);used+=n;out[used]=0;} (void)pclose(p);return 0;
}

static int run_diagnostic(const char *action,const char *target,char *out,size_t cap){
    if(cap==0)return -1;
    out[0]=0;
    if(strcmp(action,"ping")==0 || strcmp(action,"traceroute")==0) return run_network_tool(action,target,out,cap);
    if(strcmp(action,"network")==0){
        char host[256]="unknown";(void)gethostname(host,sizeof(host)-1);size_t used=(size_t)snprintf(out,cap,"HOST\n%s\n\nNETWORK INTERFACES\n",host);struct ifaddrs *ifs=NULL;
        if(getifaddrs(&ifs)==0){for(struct ifaddrs *it=ifs;it&&used+128<cap;it=it->ifa_next){if(!it->ifa_addr||it->ifa_addr->sa_family!=AF_INET)continue;char ip[INET_ADDRSTRLEN]="—";inet_ntop(AF_INET,&((struct sockaddr_in*)it->ifa_addr)->sin_addr,ip,sizeof(ip));int n=snprintf(out+used,cap-used,"%s  %s  %s\n",it->ifa_name,ip,(it->ifa_flags&IFF_UP)?"UP":"DOWN");if(n>0)used+=strlen(out+used);}freeifaddrs(ifs);}
        FILE *routes=fopen("/proc/net/route","r");if(routes){char line[256];(void)fgets(line,sizeof(line),routes);while(fgets(line,sizeof(line),routes)){char iface[64],dest[32],gateway[32];unsigned flags=0;if(sscanf(line,"%63s %31s %31s %x",iface,dest,gateway,&flags)==4&&strcmp(dest,"00000000")==0&&(flags&1)){unsigned long gw=strtoul(gateway,NULL,16);struct in_addr addr={.s_addr=(in_addr_t)gw};char g[INET_ADDRSTRLEN]="0.0.0.0";inet_ntop(AF_INET,&addr,g,sizeof(g));used+=(size_t)snprintf(out+used,used<cap?cap-used:0,"\nDEFAULT GATEWAY\n%s via %s\n",g,iface);break;}}fclose(routes);}
        FILE *f=fopen("/etc/resolv.conf","r");if(f){char line[256];used+=snprintf(out+used,used<cap?cap-used:0,"\nDNS SERVERS\n");while(fgets(line,sizeof(line),f)&&used+128<cap){if(strncmp(line,"nameserver",10)==0){int n=snprintf(out+used,cap-used,"%s",line);if(n>0)used+=strlen(out+used);}}fclose(f);}return 0;
    }
    if(strcmp(action,"neighbors")==0){FILE *f=fopen("/proc/net/arp","r");if(!f)return -1;size_t used=0;char line[256];fgets(line,sizeof(line),f);snprintf(out,cap,"LAN NEIGHBOR CACHE\n");used=strlen(out);while(fgets(line,sizeof(line),f)&&used+128<cap){char ip[64],hw[64],mask[64],dev[64];unsigned type=0,flags=0;if(sscanf(line,"%63s %x %x %63s %63s %63s",ip,&type,&flags,hw,mask,dev)==6){int n=snprintf(out+used,cap-used,"%s  %s  %s\n",ip,hw,dev);if(n>0)used+=strlen(out+used);}}fclose(f);return 0;}
    if(strcmp(action,"status")==0){struct utsname u;char host[256]="unknown";if(uname(&u)!=0)return -1;(void)gethostname(host,sizeof(host)-1);snprintf(out,cap,"Host: %s\nSystem: %s %s\nArchitecture: %s",host,u.sysname,u.release,u.machine);return 0;}
    if(strcmp(action,"uptime")==0){FILE *f=fopen("/proc/uptime","r");double sec=0;if(!f)return -1;if(fscanf(f,"%lf",&sec)!=1){fclose(f);return -1;}fclose(f);snprintf(out,cap,"Uptime: %.0f seconds (%.1f hours)",sec,sec/3600.0);return 0;}
    if(strcmp(action,"memory")==0){FILE *f=fopen("/proc/meminfo","r");if(!f)return -1;char line[256];unsigned long total=0,available=0;while(fgets(line,sizeof(line),f)){if(sscanf(line,"MemTotal: %lu kB",&total)==1)continue;if(sscanf(line,"MemAvailable: %lu kB",&available)==1)continue;}fclose(f);if(!total)return -1;snprintf(out,cap,"Memory total: %lu MiB\nAvailable: %lu MiB\nUsed: %lu MiB",total/1024,available/1024,(total-available)/1024);return 0;}
    if(strcmp(action,"disk")==0){struct statvfs v;if(statvfs("/",&v)!=0)return -1;unsigned long long total=(unsigned long long)v.f_blocks*v.f_frsize,freeb=(unsigned long long)v.f_bavail*v.f_frsize;snprintf(out,cap,"Root filesystem\nTotal: %llu GiB\nAvailable: %llu GiB\nUsed: %llu%%",(total>>30),(freeb>>30),total?((total-freeb)*100/total):0);return 0;}
    if(strcmp(action,"processes")==0){DIR *d=opendir("/proc");if(!d)return -1;struct dirent *e;unsigned count=0;while((e=readdir(d))!=NULL){if(e->d_name[0]<'0'||e->d_name[0]>'9')continue;char *p=e->d_name;while(*p>='0'&&*p<='9')p++;if(!*p)count++;}closedir(d);snprintf(out,cap,"Process count: %u",count);return 0;}
    if(strcmp(action,"ports")==0){const char *files[]={"/proc/net/tcp","/proc/net/tcp6","/proc/net/udp","/proc/net/udp6"};const char *names[]={"TCP","TCP6","UDP","UDP6"};size_t used=0;for(int i=0;i<4;i++){FILE *f=fopen(files[i],"r");if(!f)continue;char line[512];(void)fgets(line,sizeof(line),f);while(fgets(line,sizeof(line),f)){unsigned port=0;char state[8]={0};if(sscanf(line,"%*d: %*[^:]:%x %*s %7s",&port,state)==2&&port>0&&((i<2&&strcmp(state,"0A")==0)||(i>=2&&strcmp(state,"07")==0))){int n=snprintf(out+used,used<cap?cap-used:0,"%s port %u\n",names[i],port);if(n>0)used=strlen(out);if(used>=cap-64)break;}}fclose(f);}if(!used)snprintf(out,cap,"No listening TCP or bound UDP ports found.");return 0;}
    if(strcmp(action,"services")==0){DIR *d=opendir("/proc");if(!d)return -1;struct dirent *e;size_t used=0;unsigned found=0;const char *known[]={"sshd","systemd","cron","crond","dbus-daemon","NetworkManager","nginx","apache2","httpd","docker","containerd","postgres","mariadbd","mysqld","redis-server","cupsd","avahi-daemon","smbd","nmbd","bluetoothd"};while((e=readdir(d))!=NULL){if(e->d_name[0]<'0'||e->d_name[0]>'9')continue;char path[128],name[128];snprintf(path,sizeof(path),"/proc/%s/comm",e->d_name);FILE *f=fopen(path,"r");if(!f)continue;if(!fgets(name,sizeof(name),f)){fclose(f);continue;}fclose(f);name[strcspn(name,"\r\n")]=0;for(size_t k=0;k<sizeof(known)/sizeof(known[0]);k++){if(strcmp(name,known[k])==0){int n=snprintf(out+used,used<cap?cap-used:0,"%s (PID %s)\n",name,e->d_name);if(n>0)used=strlen(out);found++;break;}}if(used>=cap-128)break;}closedir(d);if(!found)snprintf(out,cap,"No recognised service processes found.");return 0;}
    snprintf(out,cap,"Unsupported diagnostic action.");return -1;
}
static int send_register(int fd,const char *id,const char *token,const char *hostname,const char *os,const char *arch){
    char line[MAX_LINE];int n=snprintf(line,sizeof(line),"{\"type\":\"REGISTER\",\"id\":\"%s\",\"token\":\"%s\",\"hostname\":\"%s\",\"os\":\"%s\",\"arch\":\"%s\"}\n",id,token,hostname,os,arch);
    return n<0||(size_t)n>=sizeof(line)?-1:send_all(fd,line,(size_t)n);
}
typedef struct { double cpu; unsigned long long mem_total,mem_used,disk_total,disk_used,rx,tx; } Metrics;
static unsigned long long prev_total=0,prev_idle=0;
static void collect_metrics(Metrics *m){
 memset(m,0,sizeof(*m));
 FILE *f=fopen("/proc/stat","r");if(f){char line[512];unsigned long long u=0,n=0,sy=0,id=0,iw=0,irq=0,si=0,st=0;
  if(fgets(line,sizeof(line),f)){(void)sscanf(line,"cpu %llu %llu %llu %llu %llu %llu %llu %llu",&u,&n,&sy,&id,&iw,&irq,&si,&st);unsigned long long total=u+n+sy+id+iw+irq+si+st,idle=id+iw;if(prev_total&&total>prev_total){unsigned long long dt=total-prev_total,di=idle-prev_idle;m->cpu=100.0*(double)(dt-di)/(double)dt;}prev_total=total;prev_idle=idle;}fclose(f);}
 f=fopen("/proc/meminfo","r");if(f){char line[256];unsigned long long total=0,avail=0;while(fgets(line,sizeof(line),f)){if(sscanf(line,"MemTotal: %llu kB",&total)==1)continue;if(sscanf(line,"MemAvailable: %llu kB",&avail)==1)continue;}fclose(f);m->mem_total=total/1024;m->mem_used=total>avail?(total-avail)/1024:0;}
 struct statvfs v;if(statvfs("/",&v)==0){unsigned long long t=(unsigned long long)v.f_blocks*v.f_frsize,freeb=(unsigned long long)v.f_bavail*v.f_frsize;m->disk_total=t>>30;m->disk_used=(t-freeb)>>30;}
 f=fopen("/proc/net/dev","r");if(f){
  char line[512];int row=0;
  while(fgets(line,sizeof(line),f)){
   if(row++<2)continue;
   char iface[64];unsigned long long values[16]={0};
   char *colon=strchr(line,':');if(!colon)continue;
   size_t name_len=(size_t)(colon-line);
   while(name_len>0&&line[name_len-1]==' ')name_len--;
   if(name_len==0||name_len>=sizeof(iface))continue;
   memcpy(iface,line,name_len);iface[name_len]='\\0';
   int fields=sscanf(colon+1,
    "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
    &values[0],&values[1],&values[2],&values[3],&values[4],&values[5],&values[6],&values[7],
    &values[8],&values[9],&values[10],&values[11],&values[12],&values[13],&values[14],&values[15]);
   if(fields==16&&strcmp(iface,"lo")!=0){m->rx+=values[0];m->tx+=values[8];}
  }
  fclose(f);
 }
}
static int send_heartbeat(int fd,const char *id,const char *token){Metrics m;collect_metrics(&m);char line[768];int n=snprintf(line,sizeof(line),"{\"type\":\"HEARTBEAT\",\"id\":\"%s\",\"token\":\"%s\",\"cpu_percent\":%.2f,\"mem_total_mb\":%llu,\"mem_used_mb\":%llu,\"disk_total_gb\":%llu,\"disk_used_gb\":%llu,\"net_rx_bytes\":%llu,\"net_tx_bytes\":%llu}\n",id,token,m.cpu,m.mem_total,m.mem_used,m.disk_total,m.disk_used,m.rx,m.tx);return n<0||(size_t)n>=sizeof(line)?-1:send_all(fd,line,(size_t)n);}
static int send_result(int fd,const char *id,const char *token,const char *request,const char *output){
    char escaped[2300],line[MAX_LINE];json_escape(output,escaped,sizeof(escaped));
    int n=snprintf(line,sizeof(line),"{\"type\":\"RESULT\",\"id\":\"%s\",\"token\":\"%s\",\"request_id\":\"%s\",\"output\":\"%s\"}\n",id,token,request,escaped);
    return n<0||(size_t)n>=sizeof(line)?-1:send_all(fd,line,(size_t)n);
}
int main(void){
    const char *token=getenv("LAB_SHARED_TOKEN");if(!token||strlen(token)<24||strpbrk(token,"\"\\\r\n")){fprintf(stderr,"Set LAB_SHARED_TOKEN to a 24+ character secret without quotes or backslashes.\n");return 2;}
    signal(SIGINT,stop_agent);signal(SIGTERM,stop_agent);signal(SIGPIPE,SIG_IGN);
    char id[80];if(load_or_create_id(id,sizeof(id))!=0){fprintf(stderr,"Could not load or create the persistent agent ID.\n");return 1;}
    struct utsname u;if(uname(&u)!=0){perror("uname");return 1;}char hostname[256]="unknown";if(gethostname(hostname,sizeof(hostname)-1)!=0)strcpy(hostname,"unknown");
    for(size_t i=0;hostname[i];i++){unsigned char c=(unsigned char)hostname[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'))hostname[i]='_';}
    while(running){char ip[INET_ADDRSTRLEN]={0};int port=0;printf("Discovering LAB server on the local network...\n");fflush(stdout);if(discover_server(ip,sizeof(ip),&port)!=0)continue;
        int fd=connect_server(ip,port);if(fd<0){fprintf(stderr,"Unable to connect to discovered server.\n");sleep(3);continue;}printf("Discovered server at %s:%d\n",ip,port);
        char response[MAX_LINE];if(send_register(fd,id,token,hostname,u.sysname,u.machine)!=0||expect_ack(fd,"REGISTER_ACK",response,sizeof(response))!=0){fprintf(stderr,"Registration failed. Check the shared token and server.\n");close(fd);sleep(3);continue;}
        printf("Registered successfully as %s\n",id);
        while(running){for(int i=0;i<HEARTBEAT_INTERVAL&&running;i++)sleep(1);if(!running)break;
            if(send_heartbeat(fd,id,token)!=0||expect_ack(fd,"HEARTBEAT_ACK",response,sizeof(response))!=0)break;
            char action[64],request[96],target[256]="",output[2048];
            if(json_field(response,"action",action,sizeof(action))==0&&json_field(response,"request_id",request,sizeof(request))==0){
                (void)json_field(response,"target",target,sizeof(target));
                if(run_diagnostic(action,target,output,sizeof(output))!=0&&!*output)snprintf(output,sizeof(output),"Diagnostic failed: %s",action);
                if(send_result(fd,id,token,request,output)!=0)break;
            }
        }
        close(fd);if(running)printf("Connection lost. Returning to LAN discovery.\n");
    }printf("Agent stopped.\n");return 0;
}
