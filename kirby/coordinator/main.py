from __future__ import annotations

import argparse
import logging
from collections import Counter
from pathlib import Path

from kirby.config_loader import load_env_exports, load_resource_limits, load_target_config
from kirby.coordinator.aggregator import Aggregator
from kirby.coordinator.dispatcher import Dispatcher
from kirby.coordinator.planner import Planner
from kirby.execution.resource_limiter import ResourceLimiter
from kirby.logging_utils import setup_logging
from kirby.reporting.report_generator import ReportGenerator
from kirby.validation.deduplicator import Deduplicator
from kirby.validation.exploit_verifier import ExploitVerifier
from kirby.validation.impact_assessor import ImpactAssessor


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Kirby coordinator")
    parser.add_argument("--target", required=True, help="Path to target.yml")
    parser.add_argument("--limits", required=True, help="Path to resource_limits.yml")
    parser.add_argument("--output", default="report.md", help="Output markdown report path")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    return parser.parse_args()


def _plan_guidance(plan) -> dict:
    for task in plan.exploitation + plan.passive_recon:
        guidance = task.hints.get("coordinator_guidance")
        if isinstance(guidance, dict):
            return guidance
    return {}


def _bootstrap_env() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    candidates = [Path.cwd() / ".env.kirby", repo_root / ".env.kirby"]
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        load_env_exports(resolved)


def main() -> int:
    args = parse_args()
    _bootstrap_env()
    setup_logging(args.log_level)
    logger = logging.getLogger("kirby.coordinator")

    target = load_target_config(args.target)
    limits = load_resource_limits(args.limits)
    logger.info("loaded target=%s output=%s", target.name, args.output)

    limiter = ResourceLimiter(limits.global_limit, limits.per_solver)
    planner = Planner(limiter)
    dispatcher = Dispatcher(limiter)
    aggregator = Aggregator()
    coordination_log: list[dict[str, object]] = []

    # --- Discovery phase: visit the target before planning ---
    discovery_plan = planner.build_discovery_plan(target)
    logger.info("running discovery phase")
    discovery_results = dispatcher.run_tasks(discovery_plan.passive_recon)
    aggregated = aggregator.merge_discovery(discovery_results)
    logger.info(
        "discovery complete endpoints=%d tech=%s assets=%d",
        len(aggregated.attack_surface.endpoints),
        aggregated.attack_surface.tech_stack,
        len(aggregated.intelligence.assets),
    )
    coordination_log.append(
        {
            "phase": "discovery",
            "endpoints_found": len(aggregated.attack_surface.endpoints),
            "tech_stack": list(aggregated.attack_surface.tech_stack),
        }
    )

    # Build plan with REAL attack surface from discovery
    discovery_context = {
        "discovery_endpoints": len(aggregated.attack_surface.endpoints),
        "discovery_tech": aggregated.attack_surface.tech_stack,
        "discovery_assets": aggregated.intelligence.assets,
    }
    plan = planner.build_plan(target, attack_surface=aggregated.attack_surface, recon_hints=discovery_context)
    logger.info(
        "initial plan recon=%s exploitation=%s",
        [task.solver_name for task in plan.passive_recon],
        [task.solver_name for task in plan.exploitation],
    )
    coordination_log.append(
        {
            "phase": "initial-planning",
            "coordinator_guidance": _plan_guidance(plan),
            "solver_order": [task.solver_name for task in plan.passive_recon + plan.exploitation],
        }
    )
    recon_results = dispatcher.run_tasks(plan.passive_recon)
    aggregated = aggregator.merge_recon(recon_results, aggregated)
    logger.info(
        "recon complete results=%d assets=%d endpoints=%d",
        len(recon_results),
        len(aggregated.intelligence.assets),
        len(aggregated.attack_surface.endpoints),
    )

    exploit_plan = planner.build_plan(
        target=target,
        attack_surface=aggregated.attack_surface,
        recon_hints={
            "discovered_secrets": aggregated.intelligence.discovered_secrets,
            "recon_assets": aggregated.intelligence.assets,
            "recon_services": aggregated.intelligence.services,
            "recon_sources": aggregated.intelligence.sources,
        },
    )
    logger.info("post-recon exploitation plan=%s", [task.solver_name for task in exploit_plan.exploitation])
    coordination_log.append(
        {
            "phase": "post-recon-planning",
            "coordinator_guidance": _plan_guidance(exploit_plan),
            "solver_order": [task.solver_name for task in exploit_plan.exploitation],
        }
    )
    follow_up_recon_plan = planner.build_follow_up_plan(
        target=target,
        guidance=_plan_guidance(exploit_plan),
        attack_surface=aggregated.attack_surface,
        recon_hints={
            "discovered_secrets": aggregated.intelligence.discovered_secrets,
            "recon_assets": aggregated.intelligence.assets,
            "recon_services": aggregated.intelligence.services,
            "recon_sources": aggregated.intelligence.sources,
            "phase": "post-recon-follow-up",
        },
    )
    if follow_up_recon_plan.passive_recon:
        logger.info("running follow-up recon=%s", [task.solver_name for task in follow_up_recon_plan.passive_recon])
        follow_up_recon_results = dispatcher.run_tasks(follow_up_recon_plan.passive_recon)
        aggregated = aggregator.merge_recon(follow_up_recon_results, aggregated)
        logger.info(
            "follow-up recon complete results=%d assets=%d endpoints=%d",
            len(follow_up_recon_results),
            len(aggregated.intelligence.assets),
            len(aggregated.attack_surface.endpoints),
        )
        coordination_log.append(
            {
                "phase": "post-recon-follow-up",
                "coordinator_guidance": _plan_guidance(exploit_plan),
                "solver_order": [task.solver_name for task in follow_up_recon_plan.passive_recon],
            }
        )
        exploit_plan = planner.build_plan(
            target=target,
            attack_surface=aggregated.attack_surface,
            recon_hints={
                "discovered_secrets": aggregated.intelligence.discovered_secrets,
                "recon_assets": aggregated.intelligence.assets,
                "recon_services": aggregated.intelligence.services,
                "recon_sources": aggregated.intelligence.sources,
                "phase": "post-recon-follow-up-replan",
            },
        )
        coordination_log.append(
            {
                "phase": "post-recon-follow-up-replan",
                "coordinator_guidance": _plan_guidance(exploit_plan),
                "solver_order": [task.solver_name for task in exploit_plan.exploitation],
            }
        )
        logger.info("replanned exploitation=%s", [task.solver_name for task in exploit_plan.exploitation])
    exploit_results = dispatcher.run_tasks(exploit_plan.exploitation)
    aggregated = aggregator.merge_findings(exploit_results, aggregated)
    logger.info("exploitation complete results=%d findings=%d", len(exploit_results), len(aggregated.findings))

    post_guidance = planner.prompt_advisor.coordinator_advice(
        target=target,
        attack_surface=aggregated.attack_surface,
        hints={
            "discovered_secrets": aggregated.intelligence.discovered_secrets,
            "recon_assets": aggregated.intelligence.assets,
            "recon_services": aggregated.intelligence.services,
            "recon_sources": aggregated.intelligence.sources,
            "finding_summary": dict(Counter(f.vuln_type for f in aggregated.findings)),
            "phase": "post-exploitation",
        },
        limiter=limiter,
    )
    follow_up_plan = planner.build_follow_up_plan(
        target=target,
        guidance=post_guidance,
        attack_surface=aggregated.attack_surface,
        recon_hints={
            "discovered_secrets": aggregated.intelligence.discovered_secrets,
            "recon_assets": aggregated.intelligence.assets,
            "recon_services": aggregated.intelligence.services,
            "recon_sources": aggregated.intelligence.sources,
            "finding_summary": dict(Counter(f.vuln_type for f in aggregated.findings)),
            "coordinator_guidance": post_guidance,
        },
    )
    if follow_up_plan.passive_recon:
        logger.info("running post-exploitation recon=%s", [task.solver_name for task in follow_up_plan.passive_recon])
        follow_up_recon_results = dispatcher.run_tasks(follow_up_plan.passive_recon)
        aggregated = aggregator.merge_recon(follow_up_recon_results, aggregated)
        logger.info(
            "post-exploitation recon complete results=%d assets=%d endpoints=%d",
            len(follow_up_recon_results),
            len(aggregated.intelligence.assets),
            len(aggregated.attack_surface.endpoints),
        )
        coordination_log.append(
            {
                "phase": "post-exploitation-recon",
                "coordinator_guidance": post_guidance,
                "solver_order": [task.solver_name for task in follow_up_plan.passive_recon],
            }
        )
        follow_up_plan = planner.build_follow_up_plan(
            target=target,
            guidance=post_guidance,
            attack_surface=aggregated.attack_surface,
            recon_hints={
                "discovered_secrets": aggregated.intelligence.discovered_secrets,
                "recon_assets": aggregated.intelligence.assets,
                "recon_services": aggregated.intelligence.services,
                "recon_sources": aggregated.intelligence.sources,
                "finding_summary": dict(Counter(f.vuln_type for f in aggregated.findings)),
                "coordinator_guidance": post_guidance,
                "phase": "post-exploitation-recon-follow-up",
            },
        )
    if follow_up_plan.exploitation:
        logger.info("running post-exploitation follow-up=%s", [task.solver_name for task in follow_up_plan.exploitation])
        follow_up_results = dispatcher.run_tasks(follow_up_plan.exploitation)
        aggregated = aggregator.merge_findings(follow_up_results, aggregated)
        logger.info("follow-up exploitation complete results=%d findings=%d", len(follow_up_results), len(aggregated.findings))
        coordination_log.append(
            {
                "phase": "post-exploitation-replan",
                "coordinator_guidance": post_guidance,
                "solver_order": [task.solver_name for task in follow_up_plan.exploitation],
            }
        )

    verifier = ExploitVerifier()
    assessor = ImpactAssessor()
    deduper = Deduplicator()

    verified = [finding for finding in aggregated.findings if verifier.verify(finding)]
    assessed = [assessor.assess(finding) for finding in verified]
    final_findings = deduper.deduplicate(assessed)
    logger.info(
        "finalized findings raw=%d verified=%d deduped=%d",
        len(aggregated.findings),
        len(verified),
        len(final_findings),
    )

    report = ReportGenerator().generate(
        target_name=target.name,
        intelligence=aggregated.intelligence,
        attack_surface=aggregated.attack_surface,
        findings=final_findings,
        budget_snapshot=limiter.snapshot(),
        coordination_log=coordination_log,
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")
    logger.info("report written path=%s", output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
