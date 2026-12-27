/*
 * ptrace.bpf.c -- ptrace syscall
 */

#include <helpers/approver.h>
#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <helpers/task.h>

/* long ptrace(long request, pid_t pid, void *addr, void *data) */
SYSCALL_EXIT(ptrace, NR_PTRACE)
{
  const s32 request = syscall__arg(sc, 0);
  struct approval approval;
  struct ring ring;

  if (!approval__begin(&approval, EVT_PTRACE, sc)
      || !approval__check_number(&approval, ATTR_PTRACE_REQUEST, request))
    return 0;
  if (!ring__reserve_event(&ring,
                           sc->task,
                           EVT_PTRACE,
                           sc->nr,
                           sc->ret,
                           2 * sizeof(s32) + 2 * sizeof(u64)))
    return 0;

  /* === Parameter 1: ptrace_request ======================================= */
  ring__store_s32_param(&ring, request);

  /* === Parameter 2: target_pid =========================================== */
  ring__store_s32_param(&ring,
                        extract__target_pid(sc->task, syscall__arg(sc, 1)));

  /* === Parameter 3: ptrace_addr ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 2));

  /* === Parameter 4: ptrace_data ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 3));

  ring__submit_event(&ring);
  return 0;
}
