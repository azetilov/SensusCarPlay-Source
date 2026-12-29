// src/release.h against a pretended HMI: Bluetooth deactivation across CarPlay <-> Car audio toggles.
#include <ihu/ihu.h>
#include <string>
#include <vector>
static std::vector<std::wstring> posted;
static bool marked_;
static unsigned clock_=1000;
namespace shared { static struct { unsigned letting; } room_, *area=&room_; }
namespace tiles {
enum { Nothing=0 };
static bool ready() { return true; }
static bool post(const wchar_t *name,unsigned,int) { posted.push_back(name); return true; }
}
DWORD GetTickCount() { return clock_; }
DWORD GetLastError() { return 0; }
void ihu_log(const wchar_t*,...) {}
HANDLE CreateFileW(const wchar_t*,DWORD access,DWORD,void*,DWORD how,DWORD,HANDLE) {
    if(how==OPEN_EXISTING) return marked_ ? (HANDLE)5 : INVALID_HANDLE_VALUE;
    assert(access==GENERIC_WRITE && how==CREATE_ALWAYS);
    marked_=true; return (HANDLE)6;
}
BOOL CloseHandle(HANDLE) { return 1; }
BOOL DeleteFileW(const wchar_t*) { marked_=false; return 1; }
#include "../src/release.h"
int main() {
    release::begin(L"data\\");
    assert(!release::gone && !marked_);
    // 1. Session starts in CarPlay audio mode: disableBluetooth deactivates car BT.
    release::asked=1;
    release::step(true,false);
    assert(release::gone && marked_ && shared::area->letting && posted==(std::vector<std::wstring>{L"requestBTDeactive"}));
    // 2. Toggle to Car audio (0 -> 1): re-enables car BT while preserving asked=1 for toggling back.
    release::step(true,true);
    assert(!release::gone && !marked_ && !shared::area->letting && release::asked==1);
    assert(posted==(std::vector<std::wstring>{L"requestBTDeactive",L"requestBTActive"}));
    // 3. Toggle back to CarPlay audio (1 -> 0): deactivates car BT again so phone BT doesn't steal audio back.
    release::step(true,false);
    assert(release::gone && marked_ && shared::area->letting);
    assert(posted==(std::vector<std::wstring>{L"requestBTDeactive",L"requestBTActive",L"requestBTDeactive"}));
    // 4. Session ends: re-enables car BT and clears asked.
    release::back();
    assert(!release::gone && !marked_ && !shared::area->letting && !release::asked);
    assert(posted==(std::vector<std::wstring>{L"requestBTDeactive",L"requestBTActive",L"requestBTDeactive",L"requestBTActive"}));
    // 5. Session starts and ends in Car audio mode: BT stays active, back() clears asked without extra posts.
    posted.clear(); release::asked=1;
    release::step(true,true);
    assert(!release::gone && release::asked==1 && posted.empty());
    release::back();
    assert(!release::gone && !release::asked && posted.empty());
    puts("OK");
}
