"""Safe patch proposal generation and validation — never mutates the user worktree."""

from .generate import generate_patch_proposal
from .validate import validate_patch_proposal

__all__ = ["generate_patch_proposal", "validate_patch_proposal"]
