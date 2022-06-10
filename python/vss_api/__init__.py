"""HTTP service exposing the verifiable secret sharing core as a ceremony ledger."""

from .app import create_app

__all__ = ["create_app"]
