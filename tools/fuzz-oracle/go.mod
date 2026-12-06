module fuzz-oracle

go 1.27.0

toolchain go1.27.4

require (
	go.g3deon.com/pkgs/approvals v0.0.0
	go.g3deon.com/pkgs/permissions v0.0.0
)

require go.g3deon.com/pkgs/fault v0.1.0 // indirect

// The Go twins, from sibling checkouts (read-only references): approvals at the tag approvals/v0.1.0
// (e4388a9, on main), permissions at the tag permissions/v0.1.0 (a worktree of the same repository),
// fault from the first.
replace go.g3deon.com/pkgs/approvals => ../../../pkgs-ts-goref/approvals

replace go.g3deon.com/pkgs/permissions => ../../../pkgs-ts-goref-perm/permissions

replace go.g3deon.com/pkgs/fault => ../../../pkgs-ts-goref/fault
