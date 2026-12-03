import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from hermes_guardrails.modules import load_modules
from hermes_guardrails.policy import PolicyError, load_policy, resolve_for_channel


class PluginContractTests(unittest.TestCase):
    def test_module_discovery_returns_unique_well_formed_capabilities(self):
        modules = load_modules()
        names = [module["name"] for module in modules]
        self.assertTrue(names)
        self.assertEqual(len(names), len(set(names)))
        for module in modules:
            self.assertIsInstance(module.get("hooks", {}), dict)
            self.assertIsInstance(module.get("middleware", {}), dict)

    def test_register_exposes_only_declared_hooks_and_middleware(self):
        from hermes_guardrails import register

        ctx = Mock()
        register(ctx)
        hooks = [call.args[0] for call in ctx.register_hook.call_args_list]
        middleware = [call.args[0] for call in ctx.register_middleware.call_args_list]
        self.assertEqual(set(hooks), {"pre_llm_call", "post_llm_call", "pre_tool_call", "post_tool_call"})
        self.assertEqual(set(middleware), {"llm_request", "llm_execution", "tool_request", "tool_execution"})

    def test_policy_load_requires_matching_project_and_merges_channel_overrides(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ["HERMES_HOME"] = home
            policy_path = Path(home) / "guardrails" / "shop.yaml"
            policy_path.parent.mkdir(parents=True)
            policy_path.write_text(
                "project: shop\ncost:\n  ceiling_per_day_usd: 10\n  ceiling_per_session_usd: 2\n"
                "channels:\n  public:\n    cost:\n      ceiling_per_day_usd: 1\n",
                encoding="utf-8",
            )
            try:
                policy = load_policy("shop")
                effective = resolve_for_channel(policy, "public")
                self.assertEqual(effective["cost"], {"ceiling_per_day_usd": 1, "ceiling_per_session_usd": 2})
                with self.assertRaises(PolicyError):
                    load_policy("another-project")
            finally:
                os.environ.pop("HERMES_HOME", None)


if __name__ == "__main__":
    unittest.main()
