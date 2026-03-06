from __future__ import annotations

from typing import Callable

from kirby.execution.resource_limiter import ResourceLimiter
from kirby.models import SolverResult, SolverTask
from kirby.solvers.exploitation.auth_bypass_solver import AuthBypassSolver
from kirby.solvers.exploitation.basic_web_checks_solver import BasicWebChecksSolver
from kirby.solvers.exploitation.idor_solver import IDORSolver
from kirby.solvers.exploitation.path_traversal_solver import PathTraversalSolver
from kirby.solvers.exploitation.secret_validation_solver import SecretValidationSolver
from kirby.solvers.exploitation.sqli_solver import SQLiSolver
from kirby.solvers.exploitation.ssrf_solver import SSRFSolver
from kirby.solvers.exploitation.ssti_solver import SSTISolver
from kirby.solvers.exploitation.upload_solver import UploadSolver
from kirby.solvers.exploitation.xss_solver import XSSSolver
from kirby.solvers.recon.github_solver import GitHubSolver
from kirby.solvers.recon.discovery_solver import DiscoverySolver
from kirby.solvers.recon.google_dork_solver import GoogleDorkSolver
from kirby.solvers.recon.js_analysis_solver import JSAnalysisSolver
from kirby.solvers.recon.shodan_solver import ShodanSolver
from kirby.solvers.recon.subdomain_solver import SubdomainSolver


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
            "basic_web": BasicWebChecksSolver,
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
