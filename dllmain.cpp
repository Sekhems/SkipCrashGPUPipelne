#include <windows.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <fstream>
#include <mutex>
#include "MinHook.h"

#pragma comment(lib, "libMinHook.x64.lib")
#pragma comment(lib, "d3d12.lib")
#pragma comment(lib, "dxgi.lib")

// Проброс экспортов в системную version.dll
#pragma comment(linker, "/export:GetFileVersionInfoA=C:\\Windows\\System32\\version.GetFileVersionInfoA,@1")
#pragma comment(linker, "/export:GetFileVersionInfoByHandle=C:\\Windows\\System32\\version.GetFileVersionInfoByHandle,@2")
#pragma comment(linker, "/export:GetFileVersionInfoExA=C:\\Windows\\System32\\version.GetFileVersionInfoExA,@3")
#pragma comment(linker, "/export:GetFileVersionInfoExW=C:\\Windows\\System32\\version.GetFileVersionInfoExW,@4")
#pragma comment(linker, "/export:GetFileVersionInfoSizeA=C:\\Windows\\System32\\version.GetFileVersionInfoSizeA,@5")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExA=C:\\Windows\\System32\\version.GetFileVersionInfoSizeExA,@6")
#pragma comment(linker, "/export:GetFileVersionInfoSizeExW=C:\\Windows\\System32\\version.GetFileVersionInfoSizeExW,@7")
#pragma comment(linker, "/export:GetFileVersionInfoSizeW=C:\\Windows\\System32\\version.GetFileVersionInfoSizeW,@8")
#pragma comment(linker, "/export:GetFileVersionInfoW=C:\\Windows\\System32\\version.GetFileVersionInfoW,@9")
#pragma comment(linker, "/export:VerFindFileA=C:\\Windows\\System32\\version.VerFindFileA,@10")
#pragma comment(linker, "/export:VerFindFileW=C:\\Windows\\System32\\version.VerFindFileW,@11")
#pragma comment(linker, "/export:VerInstallFileA=C:\\Windows\\System32\\version.VerInstallFileA,@12")
#pragma comment(linker, "/export:VerInstallFileW=C:\\Windows\\System32\\version.VerInstallFileW,@13")
#pragma comment(linker, "/export:GetFileVersionInfoServer=C:\\Windows\\System32\\version.GetFileVersionInfoServer,@14")
#pragma comment(linker, "/export:VerLanguageNameA=C:\\Windows\\System32\\version.VerLanguageNameA,@15")
#pragma comment(linker, "/export:VerLanguageNameW=C:\\Windows\\System32\\version.VerLanguageNameW,@16")
#pragma comment(linker, "/export:VerQueryValueA=C:\\Windows\\System32\\version.VerQueryValueA,@17")
#pragma comment(linker, "/export:VerQueryValueW=C:\\Windows\\System32\\version.VerQueryValueW,@18")

static std::wstring g_ModuleDir;
static std::mutex g_LogMutex;
static ULONG_PTR g_MainModuleBase = 0;

void LogDetailedEvent(const std::string& category, const std::string& message) {
    std::lock_guard<std::mutex> lock(g_LogMutex);
    std::wstring logPath = g_ModuleDir + L"crash_log.txt";
    std::ofstream log(logPath, std::ios::app);
    if (!log.is_open()) return;

    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[512];
    sprintf_s(buf, "[%02d:%02d:%02d] [%s] %s\n", st.wHour, st.wMinute, st.wSecond, category.c_str(), message.c_str());
    log << buf;
}

// ---------------------------------------------------------
// VECTORED EXCEPTION HANDLER (РАСШИРЕННЫЙ АНАЛИЗ КРАША)
// ---------------------------------------------------------

LONG WINAPI VectoredExceptionHandler(PEXCEPTION_POINTERS pExceptionInfo) {
    DWORD code = pExceptionInfo->ExceptionRecord->ExceptionCode;
    ULONG_PTR addr = (ULONG_PTR)pExceptionInfo->ExceptionRecord->ExceptionAddress;

    if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION || code == EXCEPTION_ARRAY_BOUNDS_EXCEEDED) {
        ULONG_PTR rva = (addr >= g_MainModuleBase) ? (addr - g_MainModuleBase) : 0;

        char details[256];
        if (code == EXCEPTION_ACCESS_VIOLATION && pExceptionInfo->ExceptionRecord->NumberParameters >= 2) {
            ULONG_PTR accessType = pExceptionInfo->ExceptionRecord->ExceptionInformation[0];
            ULONG_PTR targetAddr = pExceptionInfo->ExceptionRecord->ExceptionInformation[1];
            const char* op = (accessType == 0) ? "ЧТЕНИИ" : ((accessType == 1) ? "ЗАПИСИ" : "ИСПOЛНЕНИИ");

            sprintf_s(details, "0xC0000005 (AV) при %s по адресу 0x%p | Absolute: 0x%p | RVA: 0x%X",
                op, (void*)targetAddr, (void*)addr, (UINT)rva);
        }
        else if (code == EXCEPTION_ILLEGAL_INSTRUCTION) {
            sprintf_s(details, "0xC000001D (Illegal Instruction / Неподдерживаемый AVX) | Absolute: 0x%p | RVA: 0x%X",
                (void*)addr, (UINT)rva);
        }
        else {
            sprintf_s(details, "Код: 0x%08X | Absolute: 0x%p | RVA: 0x%X", code, (void*)addr, (UINT)rva);
        }

        LogDetailedEvent("CRASH_ANALYSIS", details);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------
// ХУКИ СИСТЕМНЫХ ФУНКЦИЙ
// ---------------------------------------------------------

typedef VOID(WINAPI* PFN_ExitProcess)(UINT);
typedef BOOL(WINAPI* PFN_TerminateProcess)(HANDLE, UINT);
typedef BOOL(WINAPI* PFN_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef NTSTATUS(NTAPI* PFN_NtTerminateProcess)(HANDLE ProcessHandle, NTSTATUS ExitStatus);

PFN_ExitProcess pOrigExitProcess = nullptr;
PFN_TerminateProcess pOrigTerminateProcess = nullptr;
PFN_CreateProcessW pOrigCreateProcessW = nullptr;
PFN_NtTerminateProcess pOrigNtTerminateProcess = nullptr;

VOID WINAPI Hook_ExitProcess(UINT uExitCode) {
    LogDetailedEvent("UE5_SHUTDOWN", "Заблокирован вызов ExitProcess.");
}

BOOL WINAPI Hook_TerminateProcess(HANDLE hProcess, UINT uExitCode) {
    DWORD procId = GetProcessId(hProcess);
    if (hProcess == GetCurrentProcess() || hProcess == (HANDLE)-1 || procId == GetCurrentProcessId()) {
        LogDetailedEvent("UE5_FATAL", "Заблокирован TerminateProcess!");
        return TRUE;
    }
    return pOrigTerminateProcess(hProcess, uExitCode);
}

NTSTATUS NTAPI Hook_NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    if (ProcessHandle == GetCurrentProcess() || ProcessHandle == (HANDLE)-1 || GetProcessId(ProcessHandle) == GetCurrentProcessId()) {
        LogDetailedEvent("NTDLL", "Заблокирован NtTerminateProcess!");
        return 0;
    }
    return pOrigNtTerminateProcess(ProcessHandle, ExitStatus);
}

BOOL WINAPI Hook_CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation) {
    if (lpCommandLine && wcsstr(lpCommandLine, L"CrashReportClient")) {
        LogDetailedEvent("UE5_CRASH_REPORTER", "Заблокирован запуск CrashReportClient.");
        if (lpProcessInformation) {
            lpProcessInformation->hProcess = (HANDLE)1;
            lpProcessInformation->hThread = (HANDLE)1;
            lpProcessInformation->dwProcessId = 9999;
            lpProcessInformation->dwThreadId = 9999;
        }
        return TRUE;
    }
    return pOrigCreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
}

// ---------------------------------------------------------
// D3D12 INTERFACE HOOKS
// ---------------------------------------------------------

typedef HRESULT(STDMETHODCALLTYPE* CreateGraphicsPipelineState_t)(
    ID3D12Device* pDevice,
    const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pDesc,
    REFIID riid,
    void** ppPipelineState
    );

typedef HRESULT(STDMETHODCALLTYPE* CreateComputePipelineState_t)(
    ID3D12Device* pDevice,
    const D3D12_COMPUTE_PIPELINE_STATE_DESC* pDesc,
    REFIID riid,
    void** ppPipelineState
    );

typedef HRESULT(STDMETHODCALLTYPE* CheckFeatureSupport_t)(
    ID3D12Device* pDevice,
    D3D12_FEATURE Feature,
    void* pFeatureSupportData,
    UINT FeatureSupportDataSize
    );

CreateGraphicsPipelineState_t oCreateGraphicsPipelineState = nullptr;
CreateComputePipelineState_t oCreateComputePipelineState = nullptr;
CheckFeatureSupport_t oCheckFeatureSupport = nullptr;

HRESULT STDMETHODCALLTYPE HookedCreateGraphicsPipelineState(
    ID3D12Device* pDevice,
    const D3D12_GRAPHICS_PIPELINE_STATE_DESC* pDesc,
    REFIID riid,
    void** ppPipelineState)
{
    HRESULT hr = oCreateGraphicsPipelineState(pDevice, pDesc, riid, ppPipelineState);
    if (FAILED(hr)) {
        char buf[128];
        sprintf_s(buf, "CreateGraphicsPipelineState ошибка: 0x%08X", (UINT)hr);
        LogDetailedEvent("D3D12_ERROR", buf);
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE HookedCreateComputePipelineState(
    ID3D12Device* pDevice,
    const D3D12_COMPUTE_PIPELINE_STATE_DESC* pDesc,
    REFIID riid,
    void** ppPipelineState)
{
    HRESULT hr = oCreateComputePipelineState(pDevice, pDesc, riid, ppPipelineState);
    if (FAILED(hr)) {
        char buf[128];
        sprintf_s(buf, "CreateComputePipelineState ошибка: 0x%08X", (UINT)hr);
        LogDetailedEvent("D3D12_ERROR", buf);
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE HookedCheckFeatureSupport(
    ID3D12Device* pDevice,
    D3D12_FEATURE Feature,
    void* pFeatureSupportData,
    UINT FeatureSupportDataSize)
{
    HRESULT hr = oCheckFeatureSupport(pDevice, Feature, pFeatureSupportData, FeatureSupportDataSize);

    if (SUCCEEDED(hr) && pFeatureSupportData) {
        if (Feature == D3D12_FEATURE_SHADER_MODEL) {
            auto* data = reinterpret_cast<D3D12_FEATURE_DATA_SHADER_MODEL*>(pFeatureSupportData);
            if (data->HighestShaderModel < D3D_SHADER_MODEL_6_0) {
                data->HighestShaderModel = D3D_SHADER_MODEL_6_0;
            }
        }
    }
    return hr;
}

// ---------------------------------------------------------
// ИНИЦИАЛИЗАЦИЯ
// ---------------------------------------------------------

DWORD WINAPI InitThread(LPVOID lpParam) {
    HMODULE hSelf = (HMODULE)lpParam;
    Sleep(100);

    g_MainModuleBase = (ULONG_PTR)GetModuleHandle(NULL);

    wchar_t path[MAX_PATH] = { 0 };
    GetModuleFileNameW(hSelf, path, MAX_PATH);
    std::wstring full(path);
    size_t pos = full.find_last_of(L"\\/");
    g_ModuleDir = (pos == std::wstring::npos) ? L"" : full.substr(0, pos + 1);

    char baseBuf[128];
    sprintf_s(baseBuf, "Базовый адрес главного модуля (ImageBase): 0x%p", (void*)g_MainModuleBase);
    LogDetailedEvent("INIT", baseBuf);

    AddVectoredExceptionHandler(1, VectoredExceptionHandler);

    if (MH_Initialize() == MH_OK) {
        MH_CreateHookApi(L"kernel32", "ExitProcess", &Hook_ExitProcess, (LPVOID*)&pOrigExitProcess);
        MH_CreateHookApi(L"kernel32", "TerminateProcess", &Hook_TerminateProcess, (LPVOID*)&pOrigTerminateProcess);
        MH_CreateHookApi(L"kernel32", "CreateProcessW", &Hook_CreateProcessW, (LPVOID*)&pOrigCreateProcessW);
        MH_CreateHookApi(L"ntdll", "NtTerminateProcess", &Hook_NtTerminateProcess, (LPVOID*)&pOrigNtTerminateProcess);
        MH_EnableHook(MH_ALL_HOOKS);
    }

    ID3D12Device* pDummyDevice = nullptr;
    HRESULT hr = D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device), (void**)&pDummyDevice);

    if (SUCCEEDED(hr) && pDummyDevice) {
        void** pVTable = *reinterpret_cast<void***>(pDummyDevice);

        MH_CreateHook(pVTable[10], &HookedCreateGraphicsPipelineState, (LPVOID*)&oCreateGraphicsPipelineState);
        MH_CreateHook(pVTable[11], &HookedCreateComputePipelineState, (LPVOID*)&oCreateComputePipelineState);
        MH_CreateHook(pVTable[13], &HookedCheckFeatureSupport, (LPVOID*)&oCheckFeatureSupport);
        MH_EnableHook(MH_ALL_HOOKS);

        pDummyDevice->Release();
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(NULL, 0, InitThread, (LPVOID)hModule, 0, NULL);
        if (hThread) CloseHandle(hThread);
    }
    else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
    }
    return TRUE;
}