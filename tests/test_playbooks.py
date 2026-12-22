"""Unit tests for the response playbooks.

A playbook is what an analyst sees for an incident, so the tests pin the parts the
dashboard depends on: every listed name resolves to its own book, the steps are
numbered from 1, an unknown name still gets triage guidance, a caller cannot mutate
the stored book through the copy it receives, and the commands only ever carry the
three fixed placeholders (never values taken from logs).
"""

from __future__ import annotations

import re

import pytest

from lsadra.detection.playbooks import (
    DEFAULT_PLAYBOOK,
    get_playbook,
    list_playbook_names,
)

PLACEHOLDER = re.compile(r"<[^<>]*>")
ALLOWED_PLACEHOLDERS = {"<SOURCE_IP>", "<HOST>", "<USERNAME>"}


def test_list_playbook_names_includes_the_default():
    names = list_playbook_names()

    assert DEFAULT_PLAYBOOK in names
    assert len(names) == len(set(names))


@pytest.mark.parametrize("name", list_playbook_names())
def test_every_listed_playbook_is_well_formed(name: str):
    book = get_playbook(name)

    assert book["name"] == name
    assert isinstance(book["title"], str) and book["title"].strip()
    assert isinstance(book["steps"], list) and book["steps"]
    assert [step["id"] for step in book["steps"]] == list(range(1, len(book["steps"]) + 1))


@pytest.mark.parametrize("name", [None, "", "NO_SUCH_PLAYBOOK", "generic_triage"])
def test_an_unknown_name_falls_back_to_the_default(name):
    book = get_playbook(name)

    assert book["name"] == DEFAULT_PLAYBOOK
    assert book["steps"] == get_playbook(DEFAULT_PLAYBOOK)["steps"]


@pytest.mark.parametrize("name", list_playbook_names())
def test_the_returned_book_is_a_copy(name: str):
    first = get_playbook(name)
    first["steps"][0]["label"] = "mutated"
    first["steps"].append({"id": 99, "label": "mutated"})

    second = get_playbook(name)

    assert second["steps"][0]["label"] != "mutated"
    assert len(second["steps"]) == len(first["steps"]) - 1


@pytest.mark.parametrize("name", list_playbook_names())
def test_commands_only_use_the_fixed_placeholders(name: str):
    for step in get_playbook(name)["steps"]:
        command = step.get("command")
        assert command is None or isinstance(command, str)
        if command is None:
            continue
        assert set(PLACEHOLDER.findall(command)) <= ALLOWED_PLACEHOLDERS, step["label"]
