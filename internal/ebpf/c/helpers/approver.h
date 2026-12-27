#ifndef APPROVER_H
#define APPROVER_H

#include <definitions/approvers.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/*
 * approver.h -- drop the events that no rule can match.
 *
 * A program starts with approval__begin() and then checks the attributes that
 * the rules may refer to, the cheapest first. All functions return false as
 * soon as it is certain that no approver is going to accept the event. The
 * order of the checks makes no difference otherwise, and the strings can be
 * checked once they are part of the record.
 *
 * The attributes a program checks have to match the capabilities in
 * pkg/rules/approvers_linux.go.
 */

struct approval
{
  const struct approver_table *table; /* NULL if there is nothing to check */
  const struct approver_filter *filter;
  struct approver_stats *stats;
  u64 approvers; /* the ones that have accepted everything so far */
};

static __always_inline bool approval__intersect(struct approval *approval,
                                                u64 approvers)
{
  approval->approvers &= approvers;
  if (approval->approvers)
    return true;
  if (approval->stats)
    approval->stats->rejected++;
  return false;
}

/* The table of the attribute, or zero if the attribute doesn't matter. */
static __always_inline u32 approval__table(const struct approval *approval,
                                           enum approver_attr attr)
{
  return approval->table ? approval->filter->tables[attr] : 0;
}

/* == numbers ============================================================ */

static __always_inline bool approval__check_number(struct approval *approval,
                                                   enum approver_attr attr,
                                                   s64 value)
{
  const struct approver_range *ranges;
  u32 index = approval__table(approval, attr);
  u32 pos   = 0;
  u32 step;

  if (!index)
    return true;
  ranges = approval->table->numbers[index & (APPROVER_NUMBER_TABLES - 1)];

  /* the last range that doesn't start behind the value */
#pragma clang loop unroll(full)
  for (step = APPROVER_NUMBER_RANGES / 2; step; step /= 2)
  {
    if (ranges[(pos + step) & (APPROVER_NUMBER_RANGES - 1)].start <= value)
      pos += step;
    pos = (pos + zero) & (APPROVER_NUMBER_RANGES - 1);
  }
  return approval__intersect(approval, ranges[pos].approvers);
}

/* == bitmasks =========================================================== */

static __always_inline bool approval__check_flags(struct approval *approval,
                                                  enum approver_attr attr,
                                                  u64 value)
{
  u32 index = approval__table(approval, attr);
  u32 bits  = value;
  const u64(*approvers)[256];

  /* the tables only cover 32 bits, and no valid flag is above them */
  if (!index || value != bits)
    return true;
  barrier_var(bits);
  approvers = approval->table->flags[index & (APPROVER_FLAG_TABLES - 1)];
  return approval__intersect(approval,
                             approvers[0][bits & 0xff]
                                 | approvers[1][bits >> 8 & 0xff]
                                 | approvers[2][bits >> 16 & 0xff]
                                 | approvers[3][bits >> 24]);
}

/* == strings ============================================================ */

/* The bytes of a string that are examined per iteration. */
#define APPROVER_STEP 16

struct approver_search
{
  const struct approver_table *table;
  const struct approver_automaton *automaton;
  const struct arena *arena;
  u32 pos; /* of the string in the arena */
  u32 state;
  u64 approvers[APPROVER_SLOTS];
  u64 open[APPROVER_WORDS];
};

static __always_inline const struct approver_output *
approver__output(const struct approver_table *table, u32 state)
{
  const u32 index = table->cells[state & (APPROVER_CELLS - 1)];

  return &table->outputs[index & (APPROVER_OUTPUTS - 1)];
}

#define approver__search_step UNIQUE(approver__search_step)

/* Examines the next bytes of the string. Returns 1 to end the search. */
static long approver__search_step(u32 i, struct approver_search *search)
{
  const struct approver_table *table         = search->table;
  const struct approver_automaton *automaton = search->automaton;
  const struct arena *arena                  = search->arena;
  const u32 pos = (search->pos + i * APPROVER_STEP) & (ARENA_SIZE - 1);
  u32 state     = search->state;
  int j, k;

#pragma clang loop unroll(full)
  for (j = 0; j < APPROVER_STEP; j++)
  {
    const u8 c = arena->data[pos + j];

    if (!c)
    {
      search->state = state;
      return 1;
    }
    state = (state + automaton->classes[c]) & (APPROVER_CELLS - 1);
    state = table->cells[state];
    if (state & APPROVER_STATE_OUTPUT)
    {
      const struct approver_output *out = approver__output(table, state);

#pragma clang loop unroll(full)
      for (k = 0; k < APPROVER_SLOTS; k++)
        search->approvers[k] |= out->approvers[k];
#pragma clang loop unroll(full)
      for (k = 0; k < APPROVER_WORDS; k++)
        search->open[k] |= (search->open[k] & out->pieces[k]) << 1;
    }
  }
  search->state = state;
  return 0;
}

#define approver__search UNIQUE(approver__search)

/*
 * Returns the approvers that accept the string at `pos`. The function is not
 * static, so the verifier examines it on its own. Otherwise, it would do so
 * again for every path that leads to a call.
 */
__noinline u64 approver__search(const struct approver_table *table,
                                const struct arena *arena, u32 automaton,
                                u32 pos)
{
  struct approver_search search = { .arena = arena, .pos = pos };
  const struct approver_automaton *a;
  int i, j;

  if (!table || !arena)
    return 0; /* never happens, but the verifier insists on it */
  a = &table->automata[automaton & (APPROVER_AUTOMATA - 1)];

  search.table     = table;
  search.automaton = a;
  search.state     = a->start;
  __builtin_memcpy(search.approvers, a->approvers, sizeof(search.approvers));
  __builtin_memcpy(search.open, a->open, sizeof(search.open));
  bpf_loop(ARENA_SIZE / APPROVER_STEP, approver__search_step, &search, 0);

  if (search.state & APPROVER_STATE_OUTPUT)
  {
    const struct approver_output *out = approver__output(table, search.state);

#pragma clang loop unroll(full)
    for (i = 0; i < APPROVER_SLOTS; i++)
      search.approvers[i] |= out->end[i];
#pragma clang loop unroll(full)
    for (i = 0; i < APPROVER_WORDS; i++)
      search.open[i] |= (search.open[i] & out->tails[i]) << 1;
  }

#pragma clang loop unroll(full)
  for (i = 0; i < APPROVER_WORDS; i++)
  {
    const u64 complete = search.open[i] & a->complete[i];

    if (!complete)
      continue;
    for (j = 0; j < 64; j++)
      if (complete >> j & 1)
      {
        search.approvers[0] |= a->patterns[i * 64 + j][0];
        search.approvers[1] |= a->patterns[i * 64 + j][1];
      }
  }
  return search.approvers[0] & search.approvers[1];
}

/*
 * Checks the string that has been stored in the arena at `pos`. If that leads
 * to the rejection of the event, the arena is released.
 */
static __always_inline bool approval__check_str(struct approval *approval,
                                                enum approver_attr attr,
                                                struct arena *arena, u32 pos)
{
  u32 index = approval__table(approval, attr);

  if (!index
      || approval__intersect(approval,
                             approver__search(approval->table,
                                              arena,
                                              index,
                                              pos)))
    return true;
  arena__put(arena);
  return false;
}

/* == decision =========================================================== */

/*
 * Starts to check an event. Returns false if the event is unwanted, no matter
 * whether that is because of the policy, the process or the return value of
 * the syscall. What the process state depends on must be reported without a
 * check.
 */
static __always_inline bool approval__begin(struct approval *approval,
                                            enum event_type type,
                                            const struct syscall *sc)
{
  const enum event_policy policy = maps__get_policy(type);

  __builtin_memset(approval, 0, sizeof(*approval));
  if (policy < POLICY_PASS || maps__is_filtered(sc->task->tgid))
    return false;
  if (policy == POLICY_PASS)
    return true;

  approval->table = maps__get_approvers();
  if (!approval->table)
    return true;
  approval->filter = &approval->table->filters[type & (APPROVER_FILTERS - 1)];
  approval->approvers = approval->filter->approvers;
  if (!approval->approvers)
  {
    approval->table = NULL;
    return true;
  }
  approval->stats = maps__get_approver_stats(type);
  if (approval->stats)
    approval->stats->checked++;
  return approval__check_number(approval, ATTR_RETVAL, sc->ret);
}

#endif /* APPROVER_H */
