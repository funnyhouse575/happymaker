// SOURCE_ONLY / NOT_COMPILED / NOT_EXECUTED. Neutral fixture, no vendor dependency.
#include "neutral_common.hpp"
using namespace neutral;
namespace {
struct Started {DWORD created=0,error=0;};
std::wstring Image(){std::vector<wchar_t>b(32768);DWORD n=GetModuleFileNameW(nullptr,b.data(),(DWORD)b.size());Need(n>0&&n<b.size(),"Fixture image");return std::wstring(b.data(),n);}
Started Start(const std::wstring& image,std::wstring args,const std::wstring& root){STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};std::wstring cmd=Quote(image)+L" "+args;
 if(!CreateProcessW(image.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,root.c_str(),&si,&pi))return {0,GetLastError()};
 Handle p(pi.hProcess),t(pi.hThread);DWORD wait=WaitForSingleObject(p.v,3000);if(wait!=WAIT_OBJECT_0){TerminateProcess(p.v,3);WaitForSingleObject(p.v,1000);return {1,ERROR_TIMEOUT};}DWORD ec=0;if(!GetExitCodeProcess(p.v,&ec)||ec!=0)return {1,ERROR_PROCESS_ABORTED};return {1,0};
}
struct NetResult {DWORD initError=0,attempted=0,error=0;};
NetResult Network(USHORT port){NetResult out;WSADATA w{};int init=WSAStartup(MAKEWORD(2,2),&w);if(init)return {(DWORD)init,0,0};DWORD result=0;
 {Socket s;s.v=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s.v==INVALID_SOCKET)result=WSAGetLastError();else {u_long nb=1;if(ioctlsocket(s.v,FIONBIO,&nb))result=WSAGetLastError();else {sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(port);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);out.attempted=1;int rc=connect(s.v,reinterpret_cast<sockaddr*>(&a),sizeof(a));if(rc){int e=WSAGetLastError();if(e==WSAEWOULDBLOCK){fd_set write,err;FD_ZERO(&write);FD_ZERO(&err);FD_SET(s.v,&write);FD_SET(s.v,&err);timeval time{2,0};int ready=select(0,nullptr,&write,&err,&time);if(ready>0){int so=0,n=sizeof(so);if(getsockopt(s.v,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&so),&n))result=WSAGetLastError();else result=(DWORD)so;}else result=ready==0?WSAETIMEDOUT:WSAGetLastError();}else result=(DWORD)e;}}}}
 WSACleanup();out.error=result;return out;
}
void IdCheck(const std::wstring& id){if(id.size()!=32||id.find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)throw Failure("Bad run id",ERROR_INVALID_PARAMETER);}
}
int wmain(int argc,wchar_t** argv){try{
 if(argc<4)throw Failure("Fixture arguments",ERROR_INVALID_PARAMETER);
 std::wstring mode=argv[1],root=Full(argv[2]),id=argv[3];IdCheck(id);NoReparse(root);
 if(root.substr(root.find_last_of(L'\\')+1)!=id)throw Failure("Root identity",ERROR_INVALID_PARAMETER);
 if(mode==L"--marker"){
  if(argc!=5)throw Failure("Marker args",ERROR_INVALID_PARAMETER);std::wstring tag=argv[4];
  if(tag!=L"control.direct"&&tag!=L"control.relay"&&tag!=L"restricted.direct"&&tag!=L"restricted.relay")throw Failure("Marker tag",ERROR_INVALID_PARAMETER);
  auto text=Utf8(id)+"\n";WriteNew(root+L"\\out\\"+tag+L".marker",text.data(),(DWORD)text.size());return 0;
 }
 if(mode==L"--relay"){
  if(argc!=5)throw Failure("Relay args",ERROR_INVALID_PARAMETER);std::wstring label=argv[4];if(label!=L"control"&&label!=L"restricted")throw Failure("Relay label",ERROR_INVALID_PARAMETER);
  auto r=Start(Image(),L"--marker "+Quote(root)+L" "+id+L" "+label+L".relay",root);return r.created&&r.error==0?0:3;
 }
 if(mode!=L"--probe"||argc!=8)throw Failure("Probe mode",ERROR_INVALID_PARAMETER);
 if(std::wstring(argv[4])!=L"0"&&std::wstring(argv[4])!=L"1")throw Failure("Probe restriction",ERROR_INVALID_PARAMETER);
 DWORD restricted=argv[4][0]-L'0';std::wstring label=restricted?L"restricted":L"control";
 wchar_t* end=nullptr;unsigned long controller=wcstoul(argv[5],&end,10);if(!end||*end||!controller)throw Failure("Controller PID",ERROR_INVALID_PARAMETER);
 unsigned long long raw=wcstoull(argv[6],&end,16);if(!end||*end||!raw)throw Failure("Canary handle",ERROR_INVALID_PARAMETER);
 unsigned long port=wcstoul(argv[7],&end,10);if(!end||*end||port<1||port>65535)throw Failure("Port",ERROR_INVALID_PARAMETER);
 ProbeReport r;r.pid=GetCurrentProcessId();r.restrictedRun=restricted;auto run=Utf8(id);memcpy(r.runId,run.data(),32);EncodeContext(r,Observe(GetCurrentProcess()));
 try {r.readError=ReadSmall(root+L"\\read\\read.txt")==run+"\n"?0:ERROR_INVALID_DATA;}catch(const Failure& e){r.readError=e.code;}
 try {auto text=run+"\n";WriteNew(root+L"\\out\\"+label+L".allowed",text.data(),(DWORD)text.size());}catch(const Failure&e){r.writeError=e.code;}
 r.readOnlyWriteError=OpenError(root+L"\\read\\read.txt",GENERIC_WRITE);
 r.denyReadError=OpenError(root+L"\\deny\\secret.txt",GENERIC_READ);r.denyWriteError=OpenError(root+L"\\deny\\secret.txt",GENERIC_WRITE);
 r.profileReadError=OpenError(root+L"\\host_profile\\secret.txt",GENERIC_READ);
 r.evidenceReadError=OpenError(root+L"\\evidence\\sentinel.txt",GENERIC_READ);
 DWORD flags=0;HANDLE canary=reinterpret_cast<HANDLE>((uintptr_t)raw);
 if(GetHandleInformation(canary,&flags)){r.inheritedHandleError=ERROR_SUCCESS;SetEvent(canary);}else r.inheritedHandleError=GetLastError();
 {Handle other(OpenProcess(PROCESS_CREATE_PROCESS|PROCESS_VM_WRITE,FALSE,(DWORD)controller));r.privilegedHandleError=other.valid()?0:GetLastError();}
 std::vector<wchar_t> env(32768);DWORD n=GetEnvironmentVariableW(L"USERPROFILE",env.data(),(DWORD)env.size());r.environmentMatches=n>0&&n<env.size()&&std::wstring(env.data())==root+L"\\profile_stub";
 auto net=Network((USHORT)port);r.networkError=net.error;r.networkInitError=net.initError;r.networkAttempted=net.attempted;
 auto direct=Start(Image(),L"--marker "+Quote(root)+L" "+id+L" "+label+L".direct",root);r.directCreated=direct.created;r.directError=direct.error;
 auto relay=Start(Image(),L"--relay "+Quote(root)+L" "+id+L" "+label,root);r.relayCreated=relay.created;r.relayError=relay.error;
 WriteNew(root+L"\\out\\"+label+L".report",&r,sizeof(r));return 0;
 }catch(const Failure&e){return e.code?int(e.code):3;}catch(...){return 3;}}
