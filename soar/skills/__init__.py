"""Skills: what the SOC knows how to do on each kind of network device.

A skill is a folder with a SKILL.md file. Its front matter is the manifest: the
actions that exist and their limits, enforced by the code. The text below it
explains when and how to use them, to a person or to an AI client. An AI picks
an action and its parameters from the manifest; it never writes a command, and
nothing in the text can widen the manifest.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


SKILLS_FOLDER = Path(__file__).resolve().parent


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Minutes(_Strict):
    """How long an action may last. Every action has an end."""

    min: int = Field(ge=1)
    max: int = Field(le=1440)
    default: int

    @model_validator(mode="after")
    def _ordered(self) -> "Minutes":
        if not self.min <= self.default <= self.max:
            raise ValueError("default must be between min and max")
        return self


class SkillAction(_Strict):
    """Something the SOC can do about one IPv4 address, for a limited time."""

    key: str = Field(pattern=r"^[a-z][a-z_]+$")
    title: str
    # The same action in the past tense, for the list of what is in force.
    done: str
    description: str
    risk: Literal["MEDIUM", "HIGH"]
    # Actions in force at the same time on one device.
    max_active: int = Field(ge=1, le=50)
    minutes: Minutes
    ends: str


class Skill(_Strict):
    key: str = Field(pattern=r"^[a-z][a-z_]+$")
    title: str
    description: str
    login: Literal["ssh_key", "ssh_password", "api_token"]
    port: int = Field(ge=1, le=65535)
    username: str | None = None
    # A skill that is off is ready for a device that is not there yet:
    # SOAR_ENABLED_SKILLS turns it on.
    enabled: bool = True
    tested_on: str | None = None
    # The device downloads the list of blocked addresses from the SOC by itself:
    # the SOC never sends it a change.
    downloads_list: bool = False
    reads: list[str]
    actions: list[SkillAction] = Field(default_factory=list)
    instructions: str = Field(min_length=1)

    def action(self, key: str) -> SkillAction | None:
        return next((action for action in self.actions if action.key == key), None)

    def to_dict(self, *, instructions: bool = False) -> dict[str, Any]:
        return self.model_dump(exclude=None if instructions else {"instructions"})


def read_skill(path: Path) -> Skill:
    _, front_matter, text = path.read_text(encoding="utf-8").split("---\n", 2)
    manifest = yaml.safe_load(front_matter)
    skill = Skill(**manifest, instructions=text.strip())
    if skill.key != path.parent.name:
        raise ValueError(f"{path}: the key must be the name of the folder")
    return skill


@lru_cache(maxsize=1)
def _all_skills() -> dict[str, Skill]:
    skills = [read_skill(path) for path in sorted(SKILLS_FOLDER.glob("*/SKILL.md"))]
    return {skill.key: skill for skill in skills}


def list_skills() -> list[Skill]:
    """Every skill, with `enabled` as configured on this SOC."""
    switched_on = {key.strip() for key in os.getenv("SOAR_ENABLED_SKILLS", "").split(",")}
    return [
        skill.model_copy(update={"enabled": True}) if skill.key in switched_on else skill
        for skill in _all_skills().values()
    ]


def get_skill(key: str) -> Skill | None:
    return next((skill for skill in list_skills() if skill.key == key), None)
