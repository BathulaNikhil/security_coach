"""Static (repo) assessment engine — read-only pattern analysis."""

from .runner import run_project_assessment, run_repo_assessment, run_repo_assessment_safe

__all__ = ["run_repo_assessment", "run_repo_assessment_safe", "run_project_assessment"]