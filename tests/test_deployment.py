"""What must be true before this process serves anything (milestone 28).

A deployment fails differently from a bug. A bug is wrong behaviour you can
see. A misconfigured deployment is *correct* behaviour applied to the wrong
settings - a session cookie sent over plain http, a site crawled without
anybody proving they own it - and at runtime that does not look like a
failure. It looks fine.

These tests hold the line that it refuses to look fine.
"""

from __future__ import annotations

import pathlib
import re

import pytest

from app import billing, boot

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROD = {
    "SEO_AGENT_ENV": "production",
    "DATABASE_URL": "postgresql://user:pw@host/db",
    "SEO_AGENT_SECRET_KEYS": "k1:abc",
    "SEO_AGENT_APP_URL": "https://app.example.in",
}


def _prod(**overrides):
    return {**PROD, **overrides}


class TestAnEscapeHatchStopsAProductionBoot:
    @pytest.mark.parametrize("hatch", sorted(boot.FORBIDDEN_IN_PRODUCTION))
    def test_each_one_refuses_to_start(self, hatch):
        with pytest.raises(boot.MisconfiguredDeployment):
            boot.verify(_prod(**{hatch: "true"}))

    @pytest.mark.parametrize("hatch", sorted(boot.FORBIDDEN_IN_PRODUCTION))
    def test_the_refusal_names_the_variable(self, hatch):
        """An operator must not have to guess which setting stopped the boot."""
        with pytest.raises(boot.MisconfiguredDeployment) as caught:
            boot.verify(_prod(**{hatch: "1"}))
        assert hatch in str(caught.value)

    @pytest.mark.parametrize("truthy", ["1", "true", "TRUE", "yes", "on", " true "])
    def test_every_spelling_of_on_is_caught(self, truthy):
        """A flag read as a string has more than one way of saying yes."""
        with pytest.raises(boot.MisconfiguredDeployment):
            boot.verify(_prod(SEO_AGENT_ALLOW_INSECURE_COOKIE=truthy))

    @pytest.mark.parametrize("falsy", ["", "0", "false", "no", "off"])
    def test_an_explicitly_off_flag_is_not_a_problem(self, falsy):
        boot.verify(_prod(SEO_AGENT_ALLOW_INSECURE_COOKIE=falsy))

    def test_the_hatches_named_here_are_the_ones_the_code_reads(self):
        """A hatch the app honours but this module forgets is the whole risk."""
        declared = set(boot.FORBIDDEN_IN_PRODUCTION)
        source = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (ROOT / "app").rglob("*.py")
            if path.name != "boot.py"
        )
        found = set(re.findall(r'"(SEO_AGENT_ALLOW_[A-Z_]+)"', source))
        assert found - declared == set(), f"undeclared escape hatch: {found - declared}"

    def test_every_reason_actually_explains_itself(self):
        for name, reason in boot.FORBIDDEN_IN_PRODUCTION.items():
            assert len(reason) > 30, name


class TestWhatItCannotRunWithout:
    @pytest.mark.parametrize("name", sorted(boot.REQUIRED_IN_PRODUCTION))
    def test_each_missing_requirement_is_fatal(self, name):
        env = _prod()
        del env[name]
        with pytest.raises(boot.MisconfiguredDeployment):
            boot.verify(env)

    @pytest.mark.parametrize("name", sorted(boot.REQUIRED_IN_PRODUCTION))
    def test_a_blank_value_counts_as_missing(self, name):
        """An env var set to the empty string is the usual way this goes wrong."""
        with pytest.raises(boot.MisconfiguredDeployment):
            boot.verify(_prod(**{name: "   "}))

    def test_a_complete_production_config_starts(self):
        boot.verify(_prod())

    def test_it_reports_every_problem_at_once(self):
        """One problem per deploy would mean one redeploy per problem."""
        findings = boot.check({"SEO_AGENT_ENV": "production"})
        fatal = [finding.variable for finding in findings if finding.fatal]
        assert set(fatal) == set(boot.REQUIRED_IN_PRODUCTION)

    def test_fatal_problems_are_listed_before_warnings(self):
        findings = boot.check({"SEO_AGENT_ENV": "production"})
        fatal_flags = [finding.fatal for finding in findings]
        assert fatal_flags == sorted(fatal_flags, reverse=True)


class TestMissingMailIsAWarningNotARefusal:
    @pytest.mark.parametrize("name", sorted(boot.RECOMMENDED_IN_PRODUCTION))
    def test_a_missing_recommendation_still_boots(self, name):
        """The audit CLI and provisioning run fine without any of these."""
        boot.verify(_prod())

    def test_but_it_is_reported(self):
        findings = {finding.variable for finding in boot.check(_prod())}
        assert findings == set(boot.RECOMMENDED_IN_PRODUCTION)

    def test_nothing_is_both_required_and_recommended(self):
        assert not (set(boot.REQUIRED_IN_PRODUCTION) & set(boot.RECOMMENDED_IN_PRODUCTION))

    def test_nothing_is_both_forbidden_and_wanted(self):
        wanted = set(boot.REQUIRED_IN_PRODUCTION) | set(boot.RECOMMENDED_IN_PRODUCTION)
        assert not (wanted & set(boot.FORBIDDEN_IN_PRODUCTION))


class TestDevelopmentIsLeftAlone:
    @pytest.mark.parametrize(
        "value", ["", "development", "dev", "staging", "PRODUCTION_LIKE", "local"]
    )
    def test_only_the_exact_word_production_enforces(self, value):
        """A guess either blocks a laptop or waves through a server."""
        boot.verify({boot.ENV_VAR: value, "SEO_AGENT_ALLOW_INSECURE_COOKIE": "true"})

    def test_production_is_matched_case_insensitively(self):
        with pytest.raises(boot.MisconfiguredDeployment):
            boot.verify(_prod(SEO_AGENT_ENV="Production", DATABASE_URL=""))

    def test_an_empty_environment_is_development(self):
        assert boot.mode({}) == boot.DEVELOPMENT
        assert boot.check({}) == []


class TestTheSummaryNeverCarriesASecret:
    def test_it_reports_names_and_nothing_else(self):
        summary = boot.summary(_prod(SEO_AGENT_SECRET_KEYS="k1:thisisthesecret"))
        assert "thisisthesecret" not in repr(summary)

    def test_no_value_from_the_environment_appears_anywhere_in_it(self):
        env = _prod(DATABASE_URL="postgresql://user:hunter2@db/x")
        assert "hunter2" not in repr(boot.summary(env))

    def test_a_finding_explains_without_quoting_the_value(self):
        env = _prod(SEO_AGENT_ALLOW_UNVERIFIED_AUDIT="true")
        for finding in boot.check(env):
            assert "hunter2" not in finding.reason
            value = env.get(finding.variable, "")
            if value:
                assert value not in finding.reason


class TestTheContainer:
    def _dockerfile(self):
        return (ROOT / "Dockerfile").read_text(encoding="utf-8")

    def _command_lines(self):
        """The CMD itself, not the comments that explain it."""
        return [
            line for line in self._dockerfile().splitlines()
            if line.startswith("CMD")
        ]

    def test_it_checks_the_configuration_before_serving(self):
        """A refusal after uvicorn binds a socket protects nobody."""
        command = self._command_lines()
        assert command, "no CMD in the Dockerfile"
        line = command[0]
        assert "python -m app.boot" in line
        assert line.index("python -m app.boot") < line.index("uvicorn")

    def test_it_does_not_run_as_root(self):
        assert re.search(r"^USER\s+(?!root)", self._dockerfile(), re.MULTILINE)

    def test_the_user_is_created_before_it_is_switched_to(self):
        text = self._dockerfile()
        assert text.index("useradd") < text.index("\nUSER ")

    def test_it_ships_the_engine_and_our_extensions(self):
        """Both are imported at run time; a missing one fails on first audit."""
        text = self._dockerfile()
        for needed in ("COPY app", "COPY engine ", "COPY engine_ext", "COPY migrations"):
            assert needed in text, needed

    def test_the_app_and_the_engine_land_in_the_same_directory(self):
        """`engine_loader` finds the engine beside `app`, not by a path of its own.

        Verified by simulation rather than assertion: an `app` whose parent
        holds no `engine/` raises at import, which is what a container would
        do at boot if these two were copied to different places.
        """
        text = self._dockerfile()
        app_to = re.search(r"^COPY app (\S+)", text, re.MULTILINE).group(1)
        engine_to = re.search(r"^COPY engine (\S+)", text, re.MULTILINE).group(1)
        assert pathlib.PurePosixPath(app_to).parent == pathlib.PurePosixPath(engine_to).parent

    def test_it_states_which_copy_of_app_wins(self):
        """Two copies ship; relying on a dependency's default to pick is luck."""
        assert "PYTHONPATH=/srv" in self._dockerfile()

    def test_it_does_not_bake_a_secret(self):
        text = self._dockerfile()
        for forbidden in ("SECRET_KEYS=", "RESEND_API_KEY=", "DATAFORSEO_PASSWORD="):
            assert forbidden not in text, forbidden

    def test_the_build_context_excludes_local_state(self):
        ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
        for needed in (".env", ".venv", ".git", "tests"):
            assert needed in ignored, needed


class TestTheBlueprint:
    def _blueprint(self):
        return (ROOT / "render.yaml").read_text(encoding="utf-8")

    def _keys(self):
        return set(re.findall(r"- key: ([A-Z_]+)", self._blueprint()))

    def test_it_declares_every_variable_the_app_needs(self):
        needed = set(boot.REQUIRED_IN_PRODUCTION) | set(boot.RECOMMENDED_IN_PRODUCTION)
        assert needed - self._keys() == set()

    def test_it_declares_no_escape_hatch(self):
        """Not even set to false: a name in the file is a name someone can flip."""
        assert self._keys() & set(boot.FORBIDDEN_IN_PRODUCTION) == set()

    def test_no_secret_is_committed(self):
        """Every secret is `sync: false`, so Render asks for it in the dashboard."""
        blueprint = self._blueprint()
        inline = re.findall(r"- key: ([A-Z_]+)\s*\n\s*value: (.+)", blueprint)
        for name, value in inline:
            assert name == "SEO_AGENT_ENV", f"{name} carries an inline value: {value}"

    def test_both_services_declare_production(self):
        assert self._blueprint().count("value: production") == 2

    def test_migrations_run_in_exactly_one_place(self):
        """Two services racing `alembic upgrade head` is how a schema breaks."""
        directives = [
            line for line in self._blueprint().splitlines()
            if "alembic upgrade head" in line and not line.strip().startswith("#")
        ]
        assert len(directives) == 1, directives
        assert "preDeployCommand" in directives[0]

    def test_the_web_service_has_a_health_check(self):
        assert "healthCheckPath: /health" in self._blueprint()

    def test_there_is_a_worker_as_well_as_a_web_service(self):
        blueprint = self._blueprint()
        assert "type: web" in blueprint
        assert "type: worker" in blueprint
        assert "python -m app.worker" in blueprint


class TestHealthTellsAnOperatorTheTruth:
    def test_it_asks_billing_rather_than_asserting(self):
        """A hardcoded False stops being true the day a provider is wired in."""
        source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        assert '"payments_configured": False' not in source
        assert "billing.payments_configured()" in source

    def test_and_the_answer_is_still_no(self):
        assert billing.payments_configured() is False

    def test_the_startup_hook_verifies_the_configuration(self):
        source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        assert "boot.verify()" in source


class TestTheCli:
    def test_it_exits_non_zero_when_it_must_not_run(self, monkeypatch):
        """A zero exit here would let the container start anyway."""
        monkeypatch.setenv("SEO_AGENT_ENV", "production")
        monkeypatch.setenv("SEO_AGENT_ALLOW_UNVERIFIED_AUDIT", "true")
        for name in boot.REQUIRED_IN_PRODUCTION:
            monkeypatch.setenv(name, "set")
        assert boot.main() == 1

    def test_it_exits_zero_on_a_laptop(self, monkeypatch):
        monkeypatch.delenv("SEO_AGENT_ENV", raising=False)
        assert boot.main() == 0
