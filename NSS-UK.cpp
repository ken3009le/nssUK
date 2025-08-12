#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winternl.h>
#include <wincrypt.h>
#include <thread>
#include <chrono>
#include <string>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")

#define KEY "AES256SecureKey1234567890123456789012"
#define IV "InitializationVect"

std::string AESDecrypt(const std::string& encrypted) {
    HCRYPTPROV hProv;
    HCRYPTHASH hHash;
    HCRYPTKEY hKey;
    
    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return "";
    
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return "";
    }
    
    if (!CryptHashData(hHash, (BYTE*)KEY, strlen(KEY), 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    
    if (!CryptDeriveKey(hProv, CALG_AES_256, hHash, 0, &hKey)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    
    if (!CryptSetKeyParam(hKey, KP_IV, (BYTE*)IV, 0)) {
        CryptDestroyKey(hKey);
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    
    DWORD dwLen = encrypted.size();
    std::string decrypted;
    decrypted.resize(dwLen);
    memcpy(&decrypted[0], encrypted.data(), dwLen);
    
    if (!CryptDecrypt(hKey, 0, TRUE, 0, (BYTE*)decrypted.data(), &dwLen)) {
        decrypted.clear();
    }
    
    CryptDestroyKey(hKey);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    
    return decrypted;
}

const char* TARGET_PROCESSES[] = {
    "student.exe",
    "nssstudent.exe",
    "pcicfgui.exe",
    nullptr
};

typedef NTSTATUS(NTAPI* PNtSetInformationProcess)(
    _In_ HANDLE ProcessHandle,
    _In_ ULONG ProcessInformationClass,
    _In_ PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength
);

void SetupKernelProtection() {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return;
    
    auto NtSetInformationProcess = (PNtSetInformationProcess)GetProcAddress(ntdll, "NtSetInformationProcess");
    if (!NtSetInformationProcess) return;
    
    ULONG breakOnTermination = 1;
    NtSetInformationProcess(GetCurrentProcess(), 29, &breakOnTermination, sizeof(ULONG));
}

int main() {
    std::this_thread::sleep_for(std::chrono::milliseconds(2000 + (GetTickCount() % 3000)));
    SetupKernelProtection();
    while (true) {
        for (int i = 0; TARGET_PROCESSES[i] != nullptr; i++) {
            PROCESSENTRY32 pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32);
            
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnapshot == INVALID_HANDLE_VALUE) continue;
            
            if (Process32First(hSnapshot, &pe32)) {
                do {
                    if (_stricmp(pe32.szExeFile, TARGET_PROCESSES[i]) == 0) {
                        HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pe32.th32ProcessID);
                        if (hProcess) {
                            TerminateProcess(hProcess, 0);
                            CloseHandle(hProcess);
                        }
                    }
                } while (Process32Next(hSnapshot, &pe32));
            }
            CloseHandle(hSnapshot);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5000 + (GetTickCount() % 5000)));
    }
    return 0;
}
