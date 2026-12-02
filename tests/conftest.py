import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))


def load(name, relpath):
    """Import a Lambda handler by file path (each one is called handler.py)."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relpath))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def ingest():
    return load("ingest_handler", "lambdas/ingest/handler.py")


@pytest.fixture(scope="session")
def deid():
    return load("deid_handler", "lambdas/deidentify/handler.py")


@pytest.fixture(scope="session")
def ir():
    return load("ir_handler", "lambdas/ir_playbook/handler.py")


@pytest.fixture()
def bundle():
    import datetime
    import random

    import generate_patients

    return generate_patients.make_bundle(random.Random(7), datetime.date(2026, 11, 30))
