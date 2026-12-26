// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"context"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// CreateContext is CreateAt beneath dir opened as a caller opens the project folder, for these tests.
func CreateContext(ctx context.Context, r *Result, dir string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := beneath.Root(dir)
	if err != nil {
		return nil, rootRefusal(dir, err)
	}
	defer func() { _ = root.Close() }()
	return CreateAt(ctx, root, r, dir)
}

// Remove is RemoveAt beneath dir opened again by its path (nil when that fails: the folders inside it stay), for these
// tests.
func Remove(made []string, dir string) {
	root, err := beneath.Root(dir)
	if err != nil {
		RemoveAt(nil, made)
		return
	}
	defer func() { _ = root.Close() }()
	RemoveAt(root, made)
}

// Apply is ApplyContext without cancellation, for these tests.
func Apply(r *Result, dir string, env CheckEnv) (made []string, diags []agent.Diagnostic, ok bool, err error) {
	return ApplyContext(context.Background(), r, dir, env)
}

// ApplyContext is ApplyAt beneath dir opened as tego init opens the project folder, for these tests.
func ApplyContext(ctx context.Context, r *Result, dir string, env CheckEnv) (made []string, diags []agent.Diagnostic, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}
	root, err := beneath.Root(dir)
	if err != nil {
		return nil, nil, false, rootRefusal(dir, err)
	}
	defer func() { _ = root.Close() }()
	return ApplyAt(ctx, root, r, dir, env)
}
