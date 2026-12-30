"""
Two-Layer Pluggable Verifier Architecture (`SPEC-02 v1.0.0-rc17`):

  Layer 1 (`ProofVerifier`):
      Pluggable boundary between `lemmarium-node` (BFT / RPC / SimNet / CLI) and the verifier engine.
      Implementations: `SandboxProofVerifier`, `MockProofVerifier`, `ShadowProofVerifier`.

  Layer 2 (`KernelDriver` + `FoundationRegistry`):
      Pluggable boundary between `SandboxProofVerifier` and concrete Lean compiler toolchains
      (`setup_json_v436`, `lean_path`, ...) or third-party kernel backends (`nanoda`, `lean4lean`, `mock_v1`).
      Dispatches by `(base_env_id -> FoundationConfig -> loader_mode -> KernelDriver)` fail-closed!
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .protocol import (
    BridgeCheckRequest,
    BridgeOutcome,
    GoalCloseOutcome,
    GoalCloseRequest,
    GoalCreateRequest,
    SubgoalBalanceOutcome,
    SubgoalBalanceRequest,
    VerifyFileRequest,
    VerifyOutcome,
)


class VerifierInfraError(RuntimeError):
    """Priority-0 non-deterministic infrastructure error (never emits a paid 0x81 reject)."""


class UnknownFoundationError(VerifierInfraError):
    """Fail-closed error when a request references an unregistered `base_env_id`."""


class UnknownLoaderModeError(VerifierInfraError):
    """Fail-closed error when a foundation uses an unsupported `loader_mode` (SPEC-02 §7.3)."""


# ==============================================================================
# LAYER 1: Node <-> Verifier Interface
# ==============================================================================
class ProofVerifier(ABC):
    """Pluggable Layer-1 verifier contract consumed by `lemmarium-node` and test harnesses."""

    @abstractmethod
    def verify_file(self, req: VerifyFileRequest) -> VerifyOutcome:
        raise NotImplementedError

    @abstractmethod
    def verify_goal_create(self, req: GoalCreateRequest) -> VerifyOutcome:
        raise NotImplementedError

    @abstractmethod
    def check_goal_close(self, req: GoalCloseRequest) -> GoalCloseOutcome:
        raise NotImplementedError

    @abstractmethod
    def check_subgoal_balance(self, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        raise NotImplementedError

    @abstractmethod
    def check_bridge(self, req: BridgeCheckRequest) -> BridgeOutcome:
        raise NotImplementedError


# ==============================================================================
# LAYER 2: Verifier <-> Lean Toolchain / 3rd-Party Kernel Driver Interface
# ==============================================================================
@dataclass(frozen=True)
class FoundationConfig:
    """Declarative foundation descriptor (aligned with `mathlib-manifest.json` & SPEC-02 §7.3)."""

    base_env_id: str
    loader_mode: str
    toolchain_bin: str = ""
    ro_mathlib_dir: str = ""
    ro_harness_dir: str = ""
    mathlib_arts_host: str | None = None
    mathlib_arts_bwrap: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class KernelDriver(ABC):
    """Pluggable Layer-2 compiler/kernel backend indexed by `loader_mode`."""

    loader_mode: str

    @abstractmethod
    def verify_file(self, foundation: FoundationConfig, req: VerifyFileRequest) -> VerifyOutcome:
        raise NotImplementedError

    @abstractmethod
    def check_goal_close(self, foundation: FoundationConfig, req: GoalCloseRequest) -> GoalCloseOutcome:
        raise NotImplementedError

    @abstractmethod
    def check_subgoal_balance(self, foundation: FoundationConfig, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        raise NotImplementedError

    @abstractmethod
    def check_bridge(self, foundation: FoundationConfig, req: BridgeCheckRequest) -> BridgeOutcome:
        raise NotImplementedError

    def compile_module(
        self,
        foundation: FoundationConfig,
        workdir: str,
        mod_name: str,
        source: str,
        extra_arts: dict[str, Any] | None = None,
        emit_olean: bool = True,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        timeout: int = 60,
        max_hb_cli: int | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError(f"{type(self).__name__} does not implement compile_module")


class FoundationRegistry:
    """Multi-generation foundation & kernel-driver registry (fail-closed per SPEC-02 §7.3)."""

    def __init__(self) -> None:
        self._foundations: dict[str, FoundationConfig] = {}
        self._drivers: dict[str, KernelDriver] = {}

    def register_foundation(self, cfg: FoundationConfig) -> None:
        self._foundations[cfg.base_env_id] = cfg

    def register_driver(self, driver: KernelDriver) -> None:
        self._drivers[driver.loader_mode] = driver

    def resolve(self, base_env_id: str) -> tuple[FoundationConfig, KernelDriver]:
        cfg = self._foundations.get(base_env_id)
        if cfg is None:
            raise UnknownFoundationError(f"Unregistered base_env_id: {base_env_id!r}")
        drv = self._drivers.get(cfg.loader_mode)
        if drv is None:
            raise UnknownLoaderModeError(
                f"Unsupported loader_mode {cfg.loader_mode!r} for foundation {base_env_id!r}"
            )
        return cfg, drv

    def list_foundations(self) -> list[str]:
        return sorted(self._foundations.keys())

    def list_loader_modes(self) -> list[str]:
        return sorted(self._drivers.keys())
