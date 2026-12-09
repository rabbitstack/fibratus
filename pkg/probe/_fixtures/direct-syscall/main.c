#include "syscalls.h"

#include <Windows.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

int main(int argc, char* argv[])
{
    PVOID baseAddress = NULL;
    SIZE_T regionSize = 4096;
    
    NTSTATUS status = Sw3NtAllocateVirtualMemory(
        GetCurrentProcess(),     
        &baseAddress,            
        0,                       
        &regionSize,             
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE           
    );
    if (!NT_SUCCESS(status))
    {
        return 1;
    }
    return 0;
}
