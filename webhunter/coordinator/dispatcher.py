from __future__ import annotations

from typing import Callable

from webhunter.execution.resource_limiter import ResourceLimiter
from webhunter.models import SolverResult, SolverTask
from webhunter.solvers.exploitation.auth_bypass_solver import AuthBypassSolver
from webhunter.solvers.exploitation.idor_solver import IDORSolver
from webhunter.solvers.exploitation.path_traversal_solver import PathTraversalSolver
from webhunter.solvers.exploitation.secret_validation_solver import SecretValidationSolver
from webhunter.solvers.exploitation.sqli_solver import SQLiSolver
from webhunter.solvers.exploitation.ssrf_solver import SSRFSolver
from webhunter.solvers.exploitation.ssti_solver import SSTISolver
from webhunter.solvers.exploitation.upload_solver import UploadSolver
from webhunter.solvers.exploitation.xss_solver import XSSSolver
from webhunter.solvers.recon.github_solver import GitHubSolver
from webhunter.solvers.recon.discovery_solver import DiscoverySolver
from webhunter.solvers.recon.google_dork_solver import GoogleDorkSolver
from webhunter.solvers.recon.js_analysis_solver import JSAnalysisSolver
from webhunter.solvers.recon.shodan_solver import ShodanSolver
from webhunter.solvers.recon.subdomain_solver import SubdomainSolver


class Dispatcher:
    def __init__(self, limiter: ResourceLimiter) -> None:
        self.limiter = limiter
        self.registry: dict[str, Callable[[ResourceLimiter], object]] = {
            "discovery": DiscoverySolver,
            "google_dork": GoogleDorkSolver,
            "github": GitHubSolver,
            "shodan": ShodanSolver,
            "subdomain": SubdomainSolver,
            "js_analysis": JSAnalysisSolver,
            "xss": XSSSolver,
            "sqli": SQLiSolver,
            "idor": IDORSolver,
            "ssti": SSTISolver,
            "ssrf": SSRFSolver,
            "path_traversal": PathTraversalSolver,
            "upload": UploadSolver,
            "auth_bypass": AuthBypassSolver,
            "secret_validation": SecretValidationSolver,
        }

    def run_tasks(self, tasks: list[SolverTask]) -> list[SolverResult]:
        results: list[SolverResult] = []
        for task in tasks:
            solver_factory = self.registry.get(task.solver_name)
            if solver_factory is None:
                continue
            solver = solver_factory(self.limiter)
            results.append(solver.run(task))
        return results
