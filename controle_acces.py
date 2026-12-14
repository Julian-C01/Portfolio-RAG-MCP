"""Contrôle d'accès granulaire (RBAC / ABAC) et isolation multi-locataires (étape 32, v1.21).

100 % déterministe : ni LLM, ni réseau. Trois garanties :
- un passage n'est jamais renvoyé à une identité qui n'y est pas autorisée (filtre AVANT le reranking
  et la synthèse) ; un passage masqué n'est pas signalé, son existence reste invisible ;
- le cache sémantique est cloisonné par partition (locataire, rôles, département, habilitation) :
  deux identités qui ne voient pas les mêmes documents ne partagent jamais une entrée ;
- une identité peut être signée (HMAC-SHA256) : une identité falsifiée est rejetée.

Sans identité (None), rien n'est filtré ni cloisonné : le comportement d'avant la v1.21 est conservé.
"""

import contextlib
import contextvars
import hashlib
import hmac
import json

from pydantic import BaseModel, Field, ValidationError

LOCATAIRE_DEFAUT = "defaut"
ROLE_PUBLIC = "public"


class ContexteIdentite(BaseModel):
    id_utilisateur: str
    locataire_id: str = LOCATAIRE_DEFAUT
    roles: list[str] = Field(default_factory=lambda: [ROLE_PUBLIC])
    departement: str | None = None
    niveau_habilitation: int = Field(default=1, ge=0)


class MetadonneesAcces(BaseModel):
    """Étiquette d'accès d'un passage. Une liste vide (rôles ou départements) signifie « pas de restriction »."""
    locataire_id: str = LOCATAIRE_DEFAUT
    roles_autorises: list[str] = Field(default_factory=list)
    departements_autorises: list[str] = Field(default_factory=list)
    habilitation_min: int = Field(default=1, ge=0)


class DecisionAcces(BaseModel):
    autorise: bool
    motif: str


class GardienAcces:
    """Décide, sans jamais lever d'exception sur des données de la base."""

    def verifier_document(self, identite: ContexteIdentite, meta: MetadonneesAcces | None) -> DecisionAcces:
        if meta is None:
            return DecisionAcces(autorise=False, motif="metadonnees_invalides")
        if identite.locataire_id != meta.locataire_id:
            return DecisionAcces(autorise=False, motif="locataire")
        if identite.niveau_habilitation < meta.habilitation_min:
            return DecisionAcces(autorise=False, motif="habilitation")
        restreint = bool(meta.roles_autorises or meta.departements_autorises)
        if restreint:
            role_ok = bool(set(identite.roles) & set(meta.roles_autorises))
            departement_ok = identite.departement is not None and identite.departement in meta.departements_autorises
            if not (role_ok or departement_ok):
                return DecisionAcces(autorise=False, motif="role_ou_departement")
        return DecisionAcces(autorise=True, motif="autorise")

    def filtrer_passages(self, identite: ContexteIdentite, passages: list[dict]) -> list[dict]:
        """Garde les passages autorisés, dans l'ordre d'origine. Les passages masqués disparaissent sans trace."""
        return [p for p in passages if self.verifier_document(identite, _metadonnees(p)).autorise]


def _metadonnees(passage: dict) -> MetadonneesAcces | None:
    """Étiquette du passage (clé « acces »). Absente : passage du locataire par défaut, sans restriction.
    Présente mais illisible : None, donc refusée (refus par défaut)."""
    brut = passage.get("acces")
    if brut is None:
        return MetadonneesAcces()
    if isinstance(brut, MetadonneesAcces):
        return brut
    try:
        return MetadonneesAcces.model_validate(brut)
    except ValidationError:
        return None


GARDIEN = GardienAcces()


def cle_partition_cache(identite: ContexteIdentite) -> str:
    """Préfixe déterministe de la partition du cache : deux identités ont la même clé si et seulement si
    elles voient les mêmes documents (locataire, rôles, département, habilitation). L'id utilisateur n'y
    figure pas : des collègues au même rôle partagent le cache, sans fuite vers un autre rôle."""
    roles = ",".join(sorted(set(identite.roles)))
    return (f"loc={identite.locataire_id}|roles={roles}|dep={identite.departement or ''}"
            f"|hab={identite.niveau_habilitation}")


def _charge_signee(identite: ContexteIdentite) -> bytes:
    return json.dumps(identite.model_dump(mode="json"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def signer_identite(identite: ContexteIdentite, cle_secrete: str) -> str:
    return hmac.new(cle_secrete.encode("utf-8"), _charge_signee(identite), hashlib.sha256).hexdigest()


def verifier_signature_identite(identite: ContexteIdentite, signature: str, cle_secrete: str) -> bool:
    if not isinstance(signature, str):
        return False
    return hmac.compare_digest(signer_identite(identite, cle_secrete), signature)


# Identité courante de l'appelant : posée par le point d'entrée (CLI, MCP, coordinateur, ruche),
# lue par la recherche. Ne traverse les fils que s'ils la copient explicitement.
_IDENTITE: contextvars.ContextVar[ContexteIdentite | None] = contextvars.ContextVar("identite", default=None)


def identite_courante() -> ContexteIdentite | None:
    return _IDENTITE.get()


@contextlib.contextmanager
def identite_active(identite: ContexteIdentite | None):
    """Active une identité le temps d'un bloc. None ne change rien (rétrocompatibilité)."""
    if identite is None:
        yield
        return
    jeton = _IDENTITE.set(identite)
    try:
        yield
    finally:
        _IDENTITE.reset(jeton)
