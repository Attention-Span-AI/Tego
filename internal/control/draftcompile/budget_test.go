// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
)

func TestCompilationBudgetCountsChecksOnly(t *testing.T) {
	ctx := WithBudget(t.Context())
	b := ctx.Value(budgetKey{}).(*compileBudget)
	b.remaining = 80 * time.Millisecond
	c, err := beginCompilation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, cancel := c.startContext(); cancel == nil {
		t.Fatal("no start context")
	} else {
		time.Sleep(20 * time.Millisecond) // the child starting: the allowance's time
		cancel()
	}
	if left := c.startRun(); left <= 0 || left > 80*time.Millisecond {
		t.Fatalf("the compile budget of the first check is %v", left)
	}
	c.end()
	remaining := b.remaining
	if b.start > StartAllowance-15*time.Millisecond || remaining < 40*time.Millisecond {
		t.Fatalf("start-up time was charged to the wrong budget: start %v, remaining %v", b.start, remaining)
	}
	time.Sleep(100 * time.Millisecond) // Writer time, outside compilation.
	second, err := beginCompilation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.end()
	second.startContext()
	if left := second.startRun(); left <= 0 || left > remaining {
		t.Fatalf("writer consumed compile budget: %v left of %v", left, remaining)
	}
}

func TestCompilationBudgetIsSharedAndCancellationRetained(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	ctx := WithBudget(parent)
	if WithBudget(ctx) != ctx {
		t.Fatal("nested planning reset the total budget")
	}
	b := ctx.Value(budgetKey{}).(*compileBudget)
	b.remaining = -time.Millisecond
	c, err := beginCompilation(ctx)
	if err != nil || !errors.Is(c.exhausted(), context.DeadlineExceeded) {
		t.Fatalf("exhausted budget was reset: %v %v", err, c.exhausted())
	}
	c.end()
	cancel()
	if _, err = beginCompilation(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("request cancellation lost: %v", err)
	}
}

func TestCompilerSharesExhaustedRequestBudget(t *testing.T) {
	ctx := WithBudget(t.Context())
	ctx.Value(budgetKey{}).(*compileBudget).remaining = -time.Millisecond
	_, err := Check(ctx, Request{})
	if !errors.Is(err, context.DeadlineExceeded) || !contracts.IsCompileUnfinished(err) {
		t.Fatalf("Check reset an exhausted request budget: %v", err)
	}
}

// within bounds a request's budgets to a test's own, as a request's WithBudget would at its start.
func within(t *testing.T, start, compile time.Duration) context.Context {
	t.Helper()
	ctx := WithBudget(t.Context())
	b := ctx.Value(budgetKey{}).(*compileBudget)
	b.start, b.remaining = start, compile
	return ctx
}

// A child that takes longer to start than the whole compile budget still compiles: the time a busy machine takes to
// run a new process is the start-up allowance's, and the compile budget starts when the child says it is running.
func TestSlowChildStartIsNotTheCompilesTime(t *testing.T) {
	ctx := within(t, 20*time.Second*raceScale, 400*time.Millisecond*raceScale)
	_, err := Check(ctx, Request{Text: []byte("slow-start")}) // the test child waits 900 ms before it reads its request
	if err == nil || contracts.IsCompileUnfinished(err) || !strings.Contains(err.Error(), "no machine config") {
		t.Fatalf("a slow child start was refused as a compile that did not finish: %v", err)
	}
	waitSlots(t, 0)
}

// A compile that never finishes is not a contract that does not compile: it is a refusal in the words of a check
// that did not finish, typed, and it still wraps the deadline. A child that only sleeps was not starved, so the words
// claim no cause (TestCompileThatWasNotStarvedClaimsNoCause has the others).
func TestCompileThatNeverFinishesIsNotAnError(t *testing.T) {
	ctx := within(t, 20*time.Second, 300*time.Millisecond)
	begin := time.Now()
	_, err := Check(ctx, Request{Text: []byte("stall")})
	if !contracts.IsCompileUnfinished(err) || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), contracts.CompileNoAnswer) {
		t.Fatalf("a compile that did not finish: %v", err)
	}
	if strings.Contains(err.Error(), "does not compile") || time.Since(begin) < 250*time.Millisecond {
		t.Fatalf("wrong words or time (%v): %v", time.Since(begin), err)
	}
	waitSlots(t, 0)
}

// A child that never says it is running, within the start-up allowance, is refused in the same words.
func TestChildThatNeverStartsIsNotFinished(t *testing.T) {
	ctx := within(t, 300*time.Millisecond, 20*time.Second)
	_, err := Check(ctx, Request{Text: []byte("stall-before-ready")})
	if !contracts.IsCompileUnfinished(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a child that never started: %v", err)
	}
	waitSlots(t, 0)
}

// A caller that gives up gets the cancelled words, neither the deadline's nor a compile error's.
func TestCancelledCompileSaysItWasCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	_, err := Check(ctx, Request{Text: []byte("stall")})
	if !contracts.IsCompileUnfinished(err) || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), contracts.CompileCancelled) ||
		strings.Contains(err.Error(), contracts.CompileUnfinished) {
		t.Fatalf("cancelled compile: %v", err)
	}
	waitSlots(t, 0)
}

// A real compile error is still a contract that does not compile: Result.Error is no refusal of the typed words.
func TestRealCompileErrorIsNotUnfinished(t *testing.T) {
	_, err := Check(t.Context(), Request{})
	if err == nil || contracts.IsCompileUnfinished(err) {
		t.Fatalf("a compile error read as an unfinished one: %v", err)
	}
}

// TestTheChildsOwnBoundIsPastEveryGrant: the parent waits for its compiler child one budget and then, while the
// kernel's counters say the child is starved or working, grants it steps up to the cap (awaitCompile). The child's own
// bound on its compile is for a parent that has gone, so it must lie past everything the parent can grant: a child that
// ended its compile sooner answered "the contract does not compile" for a compile the parent was still giving time,
// and turned "not finished" into a compile error. (Until 2026-12-18 the child's bound was twice the budget, 6 s,
// against grants up to the cap of 20 s.)
func TestTheChildsOwnBoundIsPastEveryGrant(t *testing.T) {
	c, err := beginCompilation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	most := c.startRun()
	for step := c.grant(); step > 0; step = c.grant() {
		most += step
	}
	if most != Cap {
		t.Fatalf("the most a parent gives its child is %v, want the cap, %v: the test's count of the grants is wrong", most, Cap)
	}
	_, err = Check(t.Context(), Request{Text: []byte("say-bound")})
	waitSlots(t, 0)
	if err == nil || !strings.HasPrefix(err.Error(), "bound ") {
		t.Fatalf("the child did not say its bound: %v", err)
	}
	told, perr := time.ParseDuration(strings.TrimPrefix(err.Error(), "bound "))
	if perr != nil {
		t.Fatal(perr)
	}
	if told <= most {
		t.Errorf("the child ends its own compile after %v, and the parent may give it %v: every grant past %v is wasted and read as a contract that does not compile", told, most, told)
	}
	if def := (Request{}).bound(); def <= most {
		t.Errorf("a child told no bound ends its compile after %v, and a parent may give it %v", def, most)
	}
}

// TestStretchBudgetIsEveryChecksBudget: the hook a test of a package above this one lengthens the compile budget with
// (StretchBudget) sets the budget of a check outside a request and of a request's shared one, a cap no shorter, and the
// bound the child is told, twice the cap; the function it returns gives Budget and Cap back.
func TestStretchBudgetIsEveryChecksBudget(t *testing.T) {
	long := 2 * Cap
	restore := StretchBudget(long)
	restored := false
	defer func() {
		if !restored {
			restore()
		}
	}()
	alone, err := beginCompilation(t.Context())
	if err != nil || alone.runLeft != long || alone.extra != 0 {
		t.Fatalf("a check outside a request has %v and %v more (%v), want %v and no more", alone.runLeft, alone.extra, err, long)
	}
	shared := WithBudget(t.Context()).Value(budgetKey{}).(*compileBudget)
	if shared.remaining != long || shared.extra != 0 || shared.start != StartAllowance {
		t.Fatalf("a request's budget is %v and %v more after a start of %v, want %v, no more, and %v", shared.remaining, shared.extra, shared.start, long, StartAllowance)
	}
	if _, err := Check(t.Context(), Request{Text: []byte("say-bound")}); err == nil || !strings.Contains(err.Error(), "bound "+(2*long).String()) {
		t.Fatalf("the child was told %v, want a bound of %v", err, 2*long)
	}
	waitSlots(t, 0)
	restore()
	restored = true
	back, err := beginCompilation(t.Context())
	if err != nil || back.runLeft != Budget || back.extra != Cap-Budget {
		t.Fatalf("after the restore a check has %v and %v more (%v), want %v and %v", back.runLeft, back.extra, err, Budget, Cap-Budget)
	}
	if _, err := Check(t.Context(), Request{Text: []byte("say-bound")}); err == nil || !strings.Contains(err.Error(), "bound "+(2*Cap).String()) {
		t.Fatalf("after the restore the child was told %v, want a bound of %v", err, 2*Cap)
	}
	waitSlots(t, 0)
	if got := (Request{}).bound(); got != 2*Cap {
		t.Fatalf("a request that names no bound gives the child %v, want %v", got, 2*Cap)
	}
}
