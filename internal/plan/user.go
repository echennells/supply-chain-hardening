//go:build linux || darwin

package plan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/echennells/supply-chain-hardening/internal/runas"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// UserApplyHandler is the internal subcommand that applies a user's steps in
// a child running as that user.
const UserApplyHandler = "apply-user"

type userRequest struct {
	// Root is where the child's trust walk starts: "/" in production, a fake
	// root in tests. The child acts with the user's privileges only, so this
	// choice gives nobody more than the user already has.
	Root   string `json:"root"`
	DryRun bool   `json:"dry_run"`
	Steps  []Step `json:"steps"`
}

type userResponse struct {
	Results []Result `json:"results"`
}

// Handlers are the internal subcommands of package plan, for runas.Main.
func Handlers() map[string]runas.Handler {
	return map[string]runas.Handler{UserApplyHandler: ServeUserApply}
}

// ServeUserApply is the child side: it applies the steps it is given as the
// uid it runs as, under the user trust policy, and answers with the results.
// Run as root it refuses everything: this path has no allowlist.
func ServeUserApply(stdin io.Reader, stdout, stderr io.Writer) int {
	dec := json.NewDecoder(io.LimitReader(stdin, MaxPlanBytes+1))
	dec.DisallowUnknownFields()
	var req userRequest
	if err := dec.Decode(&req); err != nil {
		fmt.Fprintln(stderr, "sch: internal: unreadable request")
		return 2
	}
	euid := os.Geteuid()
	results := make([]Result, len(req.Steps))
	var r *trust.Resolver
	var openErr error
	if euid == 0 {
		openErr = fmt.Errorf("the user step runner is running as root; refusing")
	} else if r, openErr = trust.Open(req.Root); openErr == nil {
		defer r.Close()
	}
	ex := &Executor{Resolver: r, DryRun: req.DryRun, EUID: euid, EGID: os.Getegid()}
	for i, s := range req.Steps {
		if openErr != nil {
			results[i] = refused(s, openErr.Error())
		} else {
			results[i] = ex.step(s)
		}
		results[i].Index = i + 1
	}
	if err := json.NewEncoder(stdout).Encode(userResponse{Results: results}); err != nil {
		return 1
	}
	return 0
}

// RunUserSteps runs steps in a child running as c (root's side of
// ServeUserApply). root is the trust root the child walks from.
func RunUserSteps(ctx context.Context, c runas.Cred, root string, steps []Step, dryRun bool) ([]Result, error) {
	var resp userResponse
	if err := runas.Run(ctx, c, UserApplyHandler, userRequest{Root: root, DryRun: dryRun, Steps: steps}, &resp); err != nil {
		return nil, err
	}
	return resp.Results, nil
}

// SystemRunUser is Executor.RunUser for production: it looks the uid up in the
// account database and runs its steps as that account, walking from "/".
func SystemRunUser(dryRun bool) func(uid int, steps []Step) ([]Result, error) {
	return func(uid int, steps []Step) ([]Result, error) {
		c, err := runas.Lookup(uid)
		if err != nil {
			return nil, err
		}
		return RunUserSteps(context.Background(), c, "/", steps, dryRun)
	}
}
