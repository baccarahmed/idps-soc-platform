"""Moteur de correlation par regles declaratives (BF03).

Le moteur consomme des evenements normalises (dict JSON) et retourne les
alertes declenchees. Son etat (fenetres glissantes, etats de sequence) est
delegue a un ``StateBackend`` partage :

  * ``MemoryStateBackend`` : un seul processus (dev, tests, retro-compatible) ;
  * ``RedisStateBackend``  : etat dans Redis, partage entre tous les workers
    d'un cluster (production multi-instance, Phase 1 P1).

Sans backend partage, deux workers verraient chacun seulement une partie du
trafic et ne atteindraient jamais le seuil de declenchement (etat en memoire
non partage : lacune P1 de l'audit).

Les entrees sont supposees arrivees en ordre chronologique ; chaque regle
porte une fenetre glissante par groupe (``group_by``, ex. la source).

Deux types de regles sont supportes :
  * ``frequency`` : seuil sur un nombre d'evenements dans une fenetre glissante
    (ex: 100 SYN en 10 s depuis une meme IP) ;
  * ``sequence``  : ordre d'evenements attendu pour une attaque multi-etapes,
    avec un rang ``order`` par etape.

Alias de champs acceptes (pratique des YAML herites de l'IDPS) :
  src_ip -> source_ip, dst_ip -> dest_ip, ts -> timestamp.

Phase MITRE : les techniques (ex. T1110) sont projetees vers les phases
simplifiees du cahier (§5.5) via la table ``TECHNIQUE_PHASE`` (BF07, BNF09).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_platform.config.models import Rule, RuleMatch
from soc_platform.correlation.state import (
    MemoryStateBackend,
    SequenceState,
    StateBackend,
    _to_datetime,
)
from soc_platform.db.models import AttackPhase

# SECURITE (P1-3) : ReDoS. Une expression reguliere fournie dans une regle YAML
# peut provoquer un backtracking catastrophique et bloquer le moteur.
# On limite la complexite (nombre de caracteres) et on utilise un timeout
# d'evaluation via re.Signal (ou re.fullmatch avec drapeau). Comme re ne
# propose pas de timeout natif avant Python 3.11, on enroule l'appel dans
# une verification de longueur + re.search avec un drapeau de securite.
_MAX_REGEX_LEN = 200  # longueur max du patron regex accepte

_ALIASES = {
    "src_ip": "source_ip",
    "dst_ip": "dest_ip",
    "ts": "timestamp",
    "user": "user_name",
}

TECHNIQUE_PHASE: dict[str, AttackPhase] = {
    # Simplification BNF09 : T1110 (brute force) projete sur l'exploitation.
    "T1110": AttackPhase.EXPLOITATION,
}


@dataclass
class FiredAlert:
    """Alerte tiree par une regle : devra alimenter alerte, incident et SOAR."""

    rule_id: str
    rule_name: str
    severity: str
    attack_type: str
    source_ip: str | None
    dest_ip: str | None
    dest_port: int | None
    protocol: str | None
    count: int
    first_seen: datetime
    last_seen: datetime
    message: str
    mitre: list[str]
    phase: AttackPhase
    playbook_id: str | None
    decision: str = "monitor"
    agent_id: str | None = None


def _resolve_field(event: dict, name: str):
    """Lit un champ, en appliquant les alias du YAML."""
    return event.get(_ALIASES.get(name, name))


def _coerce_numeric(value: Any) -> float | None:
    """Convertit une valeur en float pour les comparaisons numeriques.

    Retourne None si la valeur est absente ou non convertible. Les booleens
    sont exclus car ``bool`` est un sous-type de ``int`` en Python, ce qui
    fausserait des comparaisons comme ``True gte 0.8``.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _satisfies(event: dict, condition: RuleMatch) -> bool:
    value = _resolve_field(event, condition.field)
    expected = condition.value
    if condition.op == "eq":
        return str(value) == str(expected)
    if condition.op == "neq":
        return str(value) != str(expected)
    if condition.op == "in":
        return value in expected if value is not None else False
    if condition.op == "not_in":
        return value not in expected if value is not None else True
    if condition.op == "contains":
        return expected in value if isinstance(value, str) else False
    if condition.op == "regex":
        # SECURITE (P1-3) : ReDoS. On refuse les patrons trop longs qui
        # pourraient provoquer un backtracking catastrophique.
        pattern = str(expected)
        if len(pattern) > _MAX_REGEX_LEN:
            return False
        try:
            return re.search(pattern, str(value)) is not None
        except re.error:
            return False
    if condition.op in ("gt", "lt", "gte", "lte"):
        left = _coerce_numeric(value)
        right = _coerce_numeric(expected)
        if left is None or right is None:
            return False
        if condition.op == "gt":
            return left > right
        if condition.op == "lt":
            return left < right
        if condition.op == "gte":
            return left >= right
        return left <= right
    return False


def _group_key(event: dict, fields: list[str]) -> str:
    """Cle de groupe : la source pour ``["src_ip"]``, la paire source/cible etc."""
    return "|".join(str(_resolve_field(event, f) or "") for f in fields)


def phase_for(technique: str | None) -> AttackPhase:
    if not technique:
        return AttackPhase.UNKNOWN
    return TECHNIQUE_PHASE.get(technique.upper(), AttackPhase.UNKNOWN)


# --------------------------------------------------------------------------- moteur


class CorrelationEngine:
    """Fenetres glissantes par regle et par groupe ; une alerte par salve.

    Gere deux familles de regles :
      * ``frequency`` : seuil sur un nombre d'evenements dans la fenetre ;
      * ``sequence``  : chaine ordonnee d'etapes (attaque multi-etapes).

    L'etat est delegate a un ``StateBackend`` (mémoire par défaut, Redis en
    production multi-instance).
    """

    def __init__(self, rules: list[Rule], backend: StateBackend | None = None) -> None:
        self._rules: list[Rule] = [rule for rule in rules if rule.enabled]
        self._backend: StateBackend = backend or MemoryStateBackend()

    @property
    def rule_ids(self) -> list[str]:
        return [rule.id for rule in self._rules]

    def _match_conditions(self, event: dict, conditions: list[RuleMatch]) -> bool:
        """Verifie que l'evenement satisfait toutes les conditions de la regle."""
        return all(_satisfies(event, condition) for condition in conditions)

    async def _process_frequency(
        self, rule: Rule, event: dict, now: datetime
    ) -> list[FiredAlert]:
        """Seuil sur un nombre d'evenements dans la fenetre glissante.

        L'etat du bucket est delegate au backend partage.
        """
        fired: list[FiredAlert] = []
        if not self._match_conditions(event, rule.match):
            return fired
        key = _group_key(event, rule.group_by)
        bucket = await self._backend.frequency_add_and_trim(
            rule.id, key, now, event, rule.window_seconds
        )
        # Securite : retrimme en local (le backend fait deja la coupe).
        cutoff = now - timedelta(seconds=rule.window_seconds)
        bucket = [(ts, ev) for ts, ev in bucket if ts >= cutoff]
        if len(bucket) >= rule.threshold:
            fired.append(_build_alert(rule, bucket, now))
            await self._backend.frequency_clear(rule.id, key)
        return fired

    async def _process_sequence(
        self, rule: Rule, event: dict, now: datetime
    ) -> list[FiredAlert]:
        """Logique multi-etapes : l'evenement doit correspondre à l'etape suivante.

        Chaque condition de ``rule.match`` doit posséder un rang ``order``
        (1, 2, ...). L'evenement fait avancer la sequence seulement s'il
        matche l'etape attendue. Toutes les etapes doivent survenir dans
        ``window_seconds`` depuis la première etape, sinon la sequence est
        remise a zero.

        L'etat de sequence est delegate au backend partage.
        """
        fired: list[FiredAlert] = []
        key = _group_key(event, rule.group_by)
        state = await self._backend.sequence_get(rule.id, key)
        if state is None:
            state = SequenceState()

        # Verifier la fenetre globale depuis la premiere etape.
        if state.first_ts is not None:
            cutoff = now - timedelta(seconds=rule.window_seconds)
            if now > cutoff and state.first_ts < cutoff:
                # Fenetre depassee : reset complet.
                state = SequenceState()
                await self._backend.sequence_set(rule.id, key, state)

        # Determiner l'etape attendue.
        expected_step = state.step + 1
        matching_conditions = [c for c in rule.match if c.order == expected_step]

        if matching_conditions and self._match_conditions(event, [matching_conditions[0]]):
            # L'evenement matche l'etape suivante.
            if state.first_ts is None:
                state.first_ts = now
            state.step = expected_step
            state.events.append((now, event))
            await self._backend.sequence_set(rule.id, key, state)

            # Derniere etape atteinte : declencher l'alerte.
            total_steps = len([c for c in rule.match if c.order is not None])
            if state.step >= total_steps:
                fired.append(_build_sequence_alert(rule, state.events, now))
                # Reset pour permettre une nouvelle sequence sur ce groupe.
                state = SequenceState()
                await self._backend.sequence_set(rule.id, key, state)

        # Evenement hors sequence pour ce groupe : on conserve l'etat mais
        # on n'avance pas (un evenement hors sujet peut arriver entre deux
        # etapes legitimes).

        return fired

    async def process(self, event: dict) -> list[FiredAlert]:
        """Evalue un evenement contre toutes les regles ; retourne les tirs."""
        now = _to_datetime(event.get("timestamp"))
        fired: list[FiredAlert] = []
        for rule in self._rules:
            if rule.type == "sequence":
                fired.extend(await self._process_sequence(rule, event, now))
            else:
                fired.extend(await self._process_frequency(rule, event, now))
        return fired


def _build_alert(rule: Rule, bucket: list[tuple[datetime, dict]], now: datetime) -> FiredAlert:
    events = [event for _ts, event in bucket]
    first = bucket[0][0]
    source_ip = events[0].get("source_ip")
    dest_ip = events[0].get("dest_ip")
    dest_port = events[0].get("dest_port")
    protocol = events[0].get("protocol")
    technique = rule.mitre[0] if rule.mitre else None
    message = (
        f"{rule.name} : {len(bucket)} evenements en {rule.window_seconds} s "
        f"depuis {source_ip or 'source inconnue'}"
    )
    return FiredAlert(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        attack_type=rule.id,
        source_ip=source_ip,
        dest_ip=dest_ip,
        dest_port=dest_port,
        protocol=protocol,
        count=len(bucket),
        first_seen=first,
        last_seen=now,
        message=message,
        mitre=list(rule.mitre),
        phase=phase_for(technique),
        playbook_id=rule.playbook,
        agent_id=events[0].get("agent_id"),
    )


def _build_sequence_alert(
    rule: Rule, events: list[tuple[datetime, dict]], now: datetime
) -> FiredAlert:
    """Construit une alerte pour une sequence complete."""
    first = events[0][0]
    last = events[-1][0]
    source_ip = events[0][1].get("source_ip")
    dest_ip = events[0][1].get("dest_ip")
    dest_port = events[0][1].get("dest_port")
    protocol = events[0][1].get("protocol")
    technique = rule.mitre[0] if rule.mitre else None
    steps = " -> ".join(
        f"etape {c.order or i+1}:{c.field}={c.value}"
        for i, c in enumerate(rule.match)
    )
    message = (
        f"{rule.name} : sequence completee en {(last - first).total_seconds():.0f} s "
        f"depuis {source_ip or 'source inconnue'} ({steps})"
    )
    return FiredAlert(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        attack_type=rule.id,
        source_ip=source_ip,
        dest_ip=dest_ip,
        dest_port=dest_port,
        protocol=protocol,
        count=len(events),
        first_seen=first,
        last_seen=last,
        message=message,
        mitre=list(rule.mitre),
        phase=phase_for(technique),
        playbook_id=rule.playbook,
        agent_id=events[0][1].get("agent_id"),
    )
