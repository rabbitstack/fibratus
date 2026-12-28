#ifndef APPROVER_DEFINITIONS
#define APPROVER_DEFINITIONS

/*
 * approvers.h -- the tables that tell which events the rules can match.
 *
 * Userspace compiles them from the rules, see internal/ebpf/approver. Every
 * approver of an event type owns a bit. The tables turn the attributes of an
 * event into the bits of the approvers that accept them. Mirror every change
 * in internal/ebpf/approver/table.go.
 */

#include <definitions/events.h>
#include <definitions/vmlinux.h>

/* Only the events named after a syscall have approvers. */
#define APPROVER_FILTERS 512        /* power of two */
#define APPROVER_NUMBER_TABLES 32   /* power of two */
#define APPROVER_NUMBER_RANGES 128  /* power of two */
#define APPROVER_FLAG_TABLES 8      /* power of two */
#define APPROVER_AUTOMATA 16        /* power of two */
#define APPROVER_OUTPUTS 2048       /* power of two */
#define APPROVER_CELLS (256 * 1024) /* power of two */

/* Conditions an approver can put on the same string. */
#define APPROVER_SLOTS 2
/* Words that keep track of the pieces of patterns found in a string. */
#define APPROVER_WORDS 4

/* An attribute of an event. */
enum approver_attr
{
  /* numbers */
  ATTR_RETVAL,
  ATTR_FD_TARGET,
  ATTR_NET_FAMILY,
  ATTR_NET_DPORT,
  ATTR_NET_SPORT,
  ATTR_SIGNAL,
  ATTR_PTRACE_REQUEST,
  ATTR_PRCTL_OPTION,
  ATTR_BPF_CMD,
  /* bitmasks */
  ATTR_FILE_FLAGS,
  ATTR_MEM_PROTECTION,
  ATTR_MMAP_FLAGS,
  /* strings */
  ATTR_FILE_PATH,
  ATTR_FILE_PATH_TARGET,
  ATTR_NET_UNIX_PATH,

  MAX_APPROVER_ATTRS = 16,
};

/* How the events of a type are checked. */
struct approver_filter
{
  u64 approvers; /* bits of all approvers, zero if every event passes */
  /* table of each attribute, zero if no approver cares about it */
  u8 tables[MAX_APPROVER_ATTRS];
};

/* The numbers from `start` up to the start of the next range. */
struct approver_range
{
  s64 start;
  u64 approvers;
};

/*
 * Finds patterns in a string. It moves from state to state with every byte. A
 * state is the index of its first cell. That cell holds the index of the
 * output, and the ones behind it the next state for each class of bytes.
 *
 * It only finds the pieces between the asterisks of a pattern. A piece counts
 * if its bit is open, and then it opens the one of the next piece. The bit
 * behind the last piece tells that the pattern is complete.
 */
struct approver_automaton
{
  u32 start; /* initial state */
  u32 pad;
  u64 approvers[APPROVER_SLOTS]; /* the ones without such a condition */
  u64 open[APPROVER_WORDS];      /* pieces that are open from the beginning */
  u64 complete[APPROVER_WORDS];  /* bits that tell a pattern is complete */
  u64 patterns[APPROVER_WORDS * 64][APPROVER_SLOTS]; /* by these bits */
  u8 classes[256];
};

/* Set if the output of the state isn't empty. */
#define APPROVER_STATE_OUTPUT (1u << 31)

/* What has been found when the automaton gets into a state. */
struct approver_output
{
  u64 approvers[APPROVER_SLOTS]; /* whose pattern has been found */
  u64 end[APPROVER_SLOTS];       /* same, but only if the string ends here */
  u64 pieces[APPROVER_WORDS];    /* pieces of patterns */
  u64 tails[APPROVER_WORDS];     /* same, but only if the string ends here */
};

struct approver_table
{
  struct approver_filter filters[APPROVER_FILTERS];
  struct approver_range numbers[APPROVER_NUMBER_TABLES]
                               [APPROVER_NUMBER_RANGES];
  u64 flags[APPROVER_FLAG_TABLES][4][256]; /* by the four bytes of the mask */
  struct approver_automaton automata[APPROVER_AUTOMATA];
  struct approver_output outputs[APPROVER_OUTPUTS];
  u32 cells[APPROVER_CELLS];
};

#endif /* APPROVER_DEFINITIONS */
