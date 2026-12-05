// SOURCE_ONLY: never compiled or executed in this package.
#pragma once
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <userenv.h>
#include <sddl.h>
#include <objbase.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cwctype>
#include <cwchar>
#include <cstdlib>
#include <utility>
#include <stdexcept>
#include <string>
#include <vector>
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"userenv.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"ws2_32.lib")
namespace neutral {
struct Failure:std::runtime_error { DWORD code; bool observedViolation; Failure(const char* m,DWORD c,bool observed=false):std::runtime_error(m),code(c),observedViolation(observed){} };
inline void Need(bool b,const char* m){if(!b){DWORD e=GetLastError();throw Failure(m,e?e:ERROR_INVALID_DATA);}}
struct Handle {
 HANDLE v=INVALID_HANDLE_VALUE;
 Handle()=default; explicit Handle(HANDLE h):v(h){}
 ~Handle(){if(v&&v!=INVALID_HANDLE_VALUE)CloseHandle(v);}
 Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
 Handle(Handle&& o) noexcept:v(o.v){o.v=INVALID_HANDLE_VALUE;}
 bool valid()const{return v&&v!=INVALID_HANDLE_VALUE;}
};
struct Socket {
 SOCKET v=INVALID_SOCKET;~Socket(){if(v!=INVALID_SOCKET)closesocket(v);}
 Socket()=default;Socket(const Socket&)=delete;Socket& operator=(const Socket&)=delete;
};
inline std::string Utf8(const std::wstring& s){if(s.empty())return {};int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),(int)s.size(),nullptr,0,nullptr,nullptr);Need(n>0,"UTF8 size");std::string r(n,'\0');Need(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),(int)s.size(),r.data(),n,nullptr,nullptr)==n,"UTF8 conversion");return r;}
inline std::string Escape(const std::string& s){std::string r;const char* h="0123456789abcdef";for(unsigned char c:s){if(c=='"'||c=='\\'){r+='\\';r+=char(c);}else if(c<32){r+="\\u00";r+=h[c>>4];r+=h[c&15];}else r+=char(c);}return r;}
inline std::wstring Quote(const std::wstring& s){if(s.find_first_of(L"\"\r\n")!=std::wstring::npos||(!s.empty()&&s.back()==L'\\'))throw Failure("Unsafe argument",ERROR_INVALID_PARAMETER);return L"\""+s+L"\"";}
inline std::wstring Full(const std::wstring& s){if(s.size()<3||!iswalpha(s[0])||s[1]!=L':'||s[2]!=L'\\'||s.find_first_of(L"\"\r\n")!=std::wstring::npos||s.find(L':',2)!=std::wstring::npos)throw Failure("Local absolute path required",ERROR_INVALID_PARAMETER);DWORD n=GetFullPathNameW(s.c_str(),0,nullptr,nullptr);Need(n>0&&n<32768,"Full path size");std::vector<wchar_t> b(n);Need(GetFullPathNameW(s.c_str(),n,b.data(),nullptr)>0,"Full path");std::wstring r(b.data());while(r.size()>3&&r.back()==L'\\')r.pop_back();return r;}
inline void NoReparse(const std::wstring& s){for(size_t i=3;i<=s.size();++i)if(i==s.size()||s[i]==L'\\'){auto p=s.substr(0,i);DWORD a=GetFileAttributesW(p.c_str());Need(a!=INVALID_FILE_ATTRIBUTES,"Path missing");if(a&FILE_ATTRIBUTE_REPARSE_POINT)throw Failure("Reparse path rejected",ERROR_REPARSE_TAG_INVALID);}}
inline std::vector<BYTE> TokenInfo(HANDLE token,TOKEN_INFORMATION_CLASS k){DWORD n=0;GetTokenInformation(token,k,nullptr,0,&n);Need(n>0&&n<65536,"TokenInfo size");std::vector<BYTE>b(n);Need(GetTokenInformation(token,k,b.data(),n,&n)!=0,"TokenInfo");return b;}
struct Context {DWORD error=0,isAppContainer=0,capabilities=0,integrity=0,elevated=0,childRestricted=0;};
inline Context Observe(HANDLE process,PSID expected=nullptr){Context r;try{HANDLE t=nullptr;Need(OpenProcessToken(process,TOKEN_QUERY,&t)!=0,"Open token");Handle token(t);auto ac=TokenInfo(t,TokenIsAppContainer);r.isAppContainer=*reinterpret_cast<DWORD*>(ac.data());auto caps=TokenInfo(t,TokenCapabilities);r.capabilities=reinterpret_cast<TOKEN_GROUPS*>(caps.data())->GroupCount;auto il=TokenInfo(t,TokenIntegrityLevel);PSID sid=reinterpret_cast<TOKEN_MANDATORY_LABEL*>(il.data())->Label.Sid;Need(sid&&IsValidSid(sid)&&*GetSidSubAuthorityCount(sid)>0,"Integrity SID");r.integrity=*GetSidSubAuthority(sid,*GetSidSubAuthorityCount(sid)-1);auto el=TokenInfo(t,TokenElevation);r.elevated=reinterpret_cast<TOKEN_ELEVATION*>(el.data())->TokenIsElevated;if(expected){auto p=TokenInfo(t,TokenAppContainerSid);PSID actualSid=reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION*>(p.data())->TokenAppContainer;if(!actualSid||!IsValidSid(actualSid)||!EqualSid(expected,actualSid))throw Failure("Wrong AppContainer SID",ERROR_ACCESS_DENIED);}PROCESS_MITIGATION_CHILD_PROCESS_POLICY policy{};Need(GetProcessMitigationPolicy(process,ProcessChildProcessPolicy,&policy,sizeof(policy))!=0,"Child policy query");r.childRestricted=policy.NoChildProcessCreation;}catch(const Failure& e){r.error=e.code?e.code:ERROR_INVALID_DATA;}return r;}
class Sha256 {
 BCRYPT_ALG_HANDLE alg_=nullptr;BCRYPT_HASH_HANDLE hash_=nullptr;std::vector<BYTE> object_;
 void Check(NTSTATUS n){if(n<0)throw Failure("BCrypt failure",(DWORD)n);}
public:
 Sha256(){try{Check(BCryptOpenAlgorithmProvider(&alg_,BCRYPT_SHA256_ALGORITHM,nullptr,0));DWORD n=0,got=0;Check(BCryptGetProperty(alg_,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&n),sizeof(n),&got,0));object_.resize(n);Check(BCryptCreateHash(alg_,&hash_,object_.data(),n,nullptr,0,0));}catch(...){if(hash_)BCryptDestroyHash(hash_);if(alg_)BCryptCloseAlgorithmProvider(alg_,0);throw;}}
 ~Sha256(){if(hash_)BCryptDestroyHash(hash_);if(alg_)BCryptCloseAlgorithmProvider(alg_,0);}
 void Add(const void* p,ULONG n){Check(BCryptHashData(hash_,(PUCHAR)p,n,0));}
 std::string Finish(){std::array<BYTE,32> b{};Check(BCryptFinishHash(hash_,b.data(),(ULONG)b.size(),0));std::string r;const char* h="0123456789ABCDEF";for(BYTE c:b){r+=h[c>>4];r+=h[c&15];}return r;}
};
inline std::string HashText(const std::string& s){Sha256 h;h.Add(s.data(),(ULONG)s.size());return h.Finish();}
inline std::string HashFile(HANDLE f){LARGE_INTEGER z{};Need(SetFilePointerEx(f,z,nullptr,FILE_BEGIN)!=0,"File rewind");Sha256 h;std::array<BYTE,65536>b{};DWORD n;while(true){Need(ReadFile(f,b.data(),(DWORD)b.size(),&n,nullptr)!=0,"Hash read");if(!n)break;h.Add(b.data(),n);}return h.Finish();}
inline std::string ReadSmall(const std::wstring& p){NoReparse(p);Handle f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));Need(f.valid(),"ReadSmall open");BY_HANDLE_FILE_INFORMATION info{};Need(GetFileInformationByHandle(f.v,&info)!=0&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))&&info.nNumberOfLinks==1,"ReadSmall regular single-link file");LARGE_INTEGER n{};Need(GetFileSizeEx(f.v,&n)!=0&&n.QuadPart>=0&&n.QuadPart<=65536,"ReadSmall size");std::string s((size_t)n.QuadPart,'\0');DWORD read=0;Need(ReadFile(f.v,s.data(),(DWORD)s.size(),&read,nullptr)!=0&&read==s.size(),"ReadSmall data");return s;}
inline void WriteNew(const std::wstring& p,const void* bytes,DWORD n){Handle f(CreateFileW(p.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));Need(f.valid(),"WriteNew open");DWORD done=0;Need(WriteFile(f.v,bytes,n,&done,nullptr)!=0&&done==n&&FlushFileBuffers(f.v),"WriteNew data");}
inline DWORD OpenError(const std::wstring& p,DWORD access){Handle f(CreateFileW(p.c_str(),access,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));return f.valid()?ERROR_SUCCESS:GetLastError();}
// Raw probe observations, not broker/strategy records. No runtime record exists yet.
#pragma pack(push,1)
struct ProbeReport {
 DWORD magic=0x524E4231,version=1,pid=0;char runId[33]{};DWORD restrictedRun=0;
 BYTE context[24]{};
 DWORD readError=0,writeError=0,readOnlyWriteError=0,denyReadError=0,denyWriteError=0,profileReadError=0,evidenceReadError=0;
 DWORD inheritedHandleError=0,privilegedHandleError=0,environmentMatches=0;
 DWORD directCreated=0,directError=0,relayCreated=0,relayError=0,networkError=0,networkInitError=0,networkAttempted=0;
};
#pragma pack(pop)
static_assert(sizeof(DWORD)==4,"DWORD layout");
static_assert(sizeof(Context)==24,"Aligned context fields");
static_assert(alignof(Context)>=alignof(DWORD),"Runtime context alignment");
static_assert(alignof(ProbeReport)==1,"Packed report wire alignment");
static_assert(offsetof(ProbeReport,restrictedRun)==45,"Probe report restricted flag offset");
static_assert(offsetof(ProbeReport,context)==49,"Probe report context wire offset");
static_assert(offsetof(ProbeReport,readError)==73,"Probe report observation offset");
static_assert(sizeof(ProbeReport)==141,"Probe report ABI v1");
inline void EncodeContext(ProbeReport& report,const Context& value){
 const DWORD words[6]={value.error,value.isAppContainer,value.capabilities,value.integrity,value.elevated,value.childRestricted};
 static_assert(sizeof(words)==sizeof(report.context),"Context wire bytes");
 std::memcpy(report.context,words,sizeof(words));
}
inline Context DecodeContext(const ProbeReport& report){
 DWORD words[6]{};
 static_assert(sizeof(words)==sizeof(report.context),"Context wire bytes");
 std::memcpy(words,report.context,sizeof(words));
 Context value{};value.error=words[0];value.isAppContainer=words[1];value.capabilities=words[2];value.integrity=words[3];value.elevated=words[4];value.childRestricted=words[5];return value;
}
}
