/*
 * Copyright 2021-2026 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package rulemodel

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

const (
	timeFmt = "15:04:05"
	dateFmt = "2006-01-02"
)

// ArgEvaluatorFunc creates the evaluator of the field that takes the argument,
// e.g. evt.arg[cmdline]. The argument is empty if the field is written without one.
type ArgEvaluatorFunc func(arg string) (eval.Evaluator, error)

// accessor is the evaluator that is read only for the events the
// source of the field can serve.
type accessor interface {
	SetAccessible(func(*event.Event) bool)
}

var (
	// evaluators and argEvaluators are filled by the init functions of the package,
	// and never modified afterwards, so the lookups need no synchronization.
	evaluators    = make(map[fields.Field]eval.Evaluator, 512)
	argEvaluators = make(map[fields.Field]ArgEvaluatorFunc, 16)
)

// Register adds the evaluator of the field, and of the fields that are read the
// same way. It is meant to be called from the init functions, so the programmer
// errors, such as the field that is registered twice, panic.
func Register(ev eval.Evaluator, f fields.Field, aliases ...fields.Field) {
	names := append([]fields.Field{f}, aliases...)
	// nothing is registered if some of the names can't be
	for _, name := range names {
		if _, ok := evaluators[name]; ok {
			panic(fmt.Sprintf("rulemodel: the evaluator of the %s field is already registered", name))
		}
		if _, ok := argEvaluators[name]; ok {
			panic(fmt.Sprintf("rulemodel: the %s field is registered with an argument", name))
		}
	}
	for _, name := range names {
		evaluators[name] = ev
	}
	setAccessible(ev, f)
}

// RegisterEvaluator adds the evaluator of the field read from the event. The evaluator is
// shared by all the programs, so it keeps no state between the evaluations. The aliases
// are the fields that are read by the very same evaluator.
func RegisterEvaluator[T any](ev *eval.FieldEvaluator[T], aliases ...fields.Field) {
	Register(ev, ev.Field, aliases...)
}

// RegisterArgEvaluator adds the function that creates the evaluator of the
// field that is written with the argument. The evaluator is created every
// time the field is compiled, since it depends on the argument.
func RegisterArgEvaluator(f fields.Field, fn ArgEvaluatorFunc, aliases ...fields.Field) {
	fields := append([]fields.Field{f}, aliases...)
	for _, field := range fields {
		if _, ok := argEvaluators[field]; ok {
			panic(fmt.Sprintf("rulemodel: the argument evaluator of the %s field is already registered", field))
		}
		if _, ok := evaluators[field]; ok {
			panic(fmt.Sprintf("rulemodel: the %s field is registered without an argument", field))
		}
	}
	for _, field := range fields {
		argEvaluators[field] = fn
	}
}

// GetEvaluator returns the evaluator of the field, or eval.ErrNoEvaluator if
// there is none.
func GetEvaluator(f fields.Field) (eval.Evaluator, error) {
	ev, ok := evaluators[f]
	if !ok {
		return nil, errNoEvaluator(f)
	}
	return ev, nil
}

// GetEvaluatorWithArg creates the evaluator of the field that takes the argument.
func GetEvaluatorWithArg(f fields.Field, arg string) (eval.Evaluator, error) {
	fn, ok := argEvaluators[f]
	if !ok {
		// the field that has the optional argument and no evaluator
		// for it is still read in its plain form
		return GetEvaluator(f)
	}
	ev, err := fn(arg)
	if err != nil {
		return nil, fmt.Errorf("%s[%s]: %w", f, arg, err)
	}
	setAccessible(ev, f)
	return ev, nil
}

// HasEvaluator tells if anything reads the field.
func HasEvaluator(f fields.Field) bool {
	_, ok := evaluators[f]
	if !ok {
		_, ok = argEvaluators[f]
	}
	return ok
}

func setAccessible(ev eval.Evaluator, f fields.Field) {
	if a, ok := ev.(accessor); ok {
		if gate := accessibleFor(f); gate != nil {
			a.SetAccessible(gate)
		}
	}
}

// parentOf returns the state of the parent process. The state that is attached
// to the process is preferred, otherwise the parent is resolved by the snapshotter.
func parentOf(ctx *eval.Context) *pstypes.PS {
	ps := ctx.Evt.PS
	if ps == nil {
		return nil
	}
	if ps.Parent != nil {
		return ps.Parent
	}
	if ps.Ppid == 0 || ctx.Resolvers == nil {
		return nil
	}
	return ctx.Resolvers.Process.Of(ctx, ps)
}

// finalUserFrameResolver finds the final user frame of the callstack once for all the
// fields that describe it.
var finalUserFrameResolver = eval.NewResolver("callstack.final_user_frame", func(e *event.Event) *callstack.Frame {
	return e.Callstack.FinalUserFrame()
})

func finalUserFrameOf(ctx *eval.Context) *callstack.Frame {
	return finalUserFrameResolver.Of(ctx, ctx.Evt)
}

// callstackModulesResolver and callstackSymbolsResolver build the modules and
// the symbols of the callstack once per event. Many rules of the same bucket
// read them, and each build walks every frame.
var (
	callstackModulesResolver = eval.NewResolver("callstack.modules", func(e *event.Event) []string {
		return e.Callstack.Modules()
	})
	callstackSymbolsResolver = eval.NewResolver("callstack.symbols", func(e *event.Event) []string {
		return e.Callstack.Symbols()
	})
)

func init() {
	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Num
		},
		Field: fields.EvtNum,
	}, fields.EvtSeq)

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.PID
		},
		Field: fields.EvtPID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Tid
		},
		Field: fields.EvtTID,
	})

	RegisterEvaluator(&eval.Uint16Evaluator{
		Get: func(ctx *eval.Context) uint16 {
			return ctx.Evt.CPU
		},
		Field: fields.EvtCPU,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Name()
		},
		Field: fields.EvtName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Category().String()
		},
		Field: fields.EvtCategory,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Description()
		},
		Field: fields.EvtDesc,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return uint64(ctx.Evt.Params.Len())
		},
		Field: fields.EvtNparams,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Time().Format(timeFmt)
		},
		Field: fields.EvtTime,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return uint8(ctx.Evt.Time().Hour())
		},
		Field: fields.EvtTimeHour,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return uint8(ctx.Evt.Time().Minute())
		},
		Field: fields.EvtTimeMin,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return uint8(ctx.Evt.Time().Second())
		},
		Field: fields.EvtTimeSec,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Timestamp
		},
		Field: fields.EvtTimeNs,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Time().Format(dateFmt)
		},
		Field: fields.EvtDate,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return uint8(ctx.Evt.Time().Day())
		},
		Field: fields.EvtDateDay,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return uint8(ctx.Evt.Time().Month())
		},
		Field: fields.EvtDateMonth,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return uint32(ctx.Evt.Time().Year())
		},
		Field: fields.EvtDateYear,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Time().Weekday().String()
		},
		Field: fields.EvtDateWeekday,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			tz, _ := ctx.Evt.Time().Zone()
			return tz
		},
		Field: fields.EvtDateTz,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			_, week := ctx.Evt.Time().ISOWeek()
			return uint8(week)
		},
		Field: fields.EvtDateWeek,
	})

	RegisterArgEvaluator(fields.EvtArg, func(name string) (eval.Evaluator, error) {
		return &eval.AnyEvaluator{
			Get: func(ctx *eval.Context) any {
				evt := ctx.Evt
				idx := evt.Params.Index(name)
				if !evt.Params.Has(idx) {
					return nil
				}
				switch evt.Params.Type(idx) {
				case params.Uint8:
					return evt.Params.GetUint8(idx)
				case params.Uint16, params.Port:
					return evt.Params.GetUint16(idx)
				case params.Uint32, params.PID, params.TID:
					return evt.Params.GetUint32(idx)
				case params.Uint64:
					return evt.Params.GetUint64(idx)
				case params.Int32:
					return evt.Params.GetInt32(idx)
				case params.Int64:
					return evt.Params.GetInt64(idx)
				case params.Time:
					return evt.Params.GetTime(idx)
				default:
					return evt.Params.Format(idx)
				}
			},
			Field: fields.EvtArg,
		}, nil
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Name
			}
			return ""
		},
		Field: fields.PsName,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Name
			}
			return ""
		},
		Field: fields.PsParentName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Cmdline
			}
			return ""
		},
		Field: fields.PsCmdline,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Cmdline
			}
			return ""
		},
		Field: fields.PsParentCmdline,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Exe
			}
			return ""
		},
		Field: fields.PsExe,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Exe
			}
			return ""
		},
		Field: fields.PsParentExe,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Args
			}
			return nil
		},
		Field: fields.PsArgs,
	})
	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Args
			}
			return nil
		},
		Field: fields.PsParentArgs,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Cwd
			}
			return ""
		},
		Field: fields.PsCwd,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Cwd
			}
			return ""
		},
		Field: fields.PsParentCwd,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Username
			}
			return ""
		},
		Field: fields.PsUsername,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Username
			}
			return ""
		},
		Field: fields.PsParentUsername,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.UUID()
			}
			return 0
		},
		Field: fields.PsUUID,
	})
	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			if ps := parentOf(ctx); ps != nil {
				return ps.UUID()
			}
			return 0
		},
		Field: fields.PsParentUUID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.PID
		},
		Field: fields.PsPid,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Ppid
			}
			return 0
		},
		Field: fields.PsPpid,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := parentOf(ctx); ps != nil {
				return ps.PID
			}
			return 0
		},
		Field: fields.PsParentPid,
	})

	RegisterArgEvaluator(fields.PsEnvs, func(name string) (eval.Evaluator, error) {
		return &eval.AnyEvaluator{
			Get: func(ctx *eval.Context) any {
				ps := ctx.Evt.PS
				if ps == nil {
					return nil
				}
				if name == "" {
					envs := make([]string, 0, len(ps.Envs))
					for k, v := range ps.Envs {
						envs = append(envs, k+":"+v)
					}
					return envs
				}
				if v, ok := ps.Envs[name]; ok {
					return v
				}
				// match on the variable name prefix
				for k, v := range ps.Envs {
					if strings.HasPrefix(k, name) {
						return v
					}
				}
				return nil
			},
			Field: fields.PsEnvs,
		}, nil
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ps := parentOf(ctx); ps != nil {
				envs := make([]string, 0, len(ps.Envs))
				for k, v := range ps.Envs {
					envs = append(envs, k+":"+v)
				}
				return envs
			}
			return nil
		},
		Field: fields.PsParentEnvs,
	})

	Register(&eval.IteratorEvaluator[*pstypes.PS]{Iter: ancestorIterator, Attrs: newProcessAttrs()}, fields.PsAncestors)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DNSName)
		},
		Field: fields.DNSName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DNSRR)
		},
		Field: fields.DNSRR,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DNSRcode)
		},
		Field: fields.DNSRcode,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Params.GetStringSliceByName(params.DNSAnswers)
		},
		Field: fields.DNSAnswers,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.CachedString(fields.ThreadCallstackSummary, func(c *eval.Context) string {
				return c.Evt.Callstack.Summary(callstack.UserSummary)
			})
		},
		Field: fields.ThreadCallstackSummary,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.CachedString(fields.ThreadCallstackDetail, func(c *eval.Context) string {
				return c.Evt.Callstack.String()
			})
		},
		Field: fields.ThreadCallstackDetail,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Callstack.Addresses()
		},
		Field: fields.ThreadCallstackAddresses,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			return ctx.Evt.Callstack.ContainsUnbacked()
		},
		Field: fields.ThreadCallstackIsUnbacked,
	})

	Register(&eval.IteratorEvaluator[callstack.Frame]{Iter: frameIterator, Attrs: newFrameAttrs(), Begin: beginFrames}, fields.ThreadCallstack)

	RegisterArgEvaluator(fields.ThreadCallstackModules, func(arg string) (eval.Evaluator, error) {
		// an absent argument is the negative index
		n := -1
		if arg != "" {
			var err error
			n, err = strconv.Atoi(arg)
			if err != nil {
				return nil, fmt.Errorf("the argument must be a number: %w", err)
			}
		}
		if n < 0 {
			return &eval.StringSliceEvaluator{
				Get: func(ctx *eval.Context) []string {
					return callstackModulesResolver.Of(ctx, ctx.Evt)
				},
				Field: fields.ThreadCallstackModules,
			}, nil
		}
		return &eval.StringEvaluator{
			Get: func(ctx *eval.Context) string {
				return ctx.Evt.Callstack.FrameAt(n).Module
			},
			Field: fields.ThreadCallstackModules,
		}, nil
	})

	RegisterArgEvaluator(fields.ThreadCallstackSymbols, func(arg string) (eval.Evaluator, error) {
		// an absent argument is the negative index
		n := -1
		if arg != "" {
			var err error
			n, err = strconv.Atoi(arg)
			if err != nil {
				return nil, fmt.Errorf("the argument must be a number: %w", err)
			}
		}
		if n < 0 {
			return &eval.StringSliceEvaluator{
				Get: func(ctx *eval.Context) []string {
					return callstackSymbolsResolver.Of(ctx, ctx.Evt)
				},
				Field: fields.ThreadCallstackSymbols,
			}, nil
		}
		return &eval.StringEvaluator{
			Get: func(ctx *eval.Context) string {
				return ctx.Evt.Callstack.FrameAt(n).Symbol
			},
			Field: fields.ThreadCallstackSymbols,
		}, nil
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := finalUserFrameOf(ctx); frame != nil {
				return filepath.Base(frame.Module)
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserModuleName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := finalUserFrameOf(ctx); frame != nil {
				return frame.Module
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserModulePath,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := finalUserFrameOf(ctx); frame != nil {
				return frame.Symbol
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserSymbolName,
	})
}
