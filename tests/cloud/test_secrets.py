"""Stored secrets: AES-256-GCM now, and old Fernet values are still read and upgraded."""

from __future__ import annotations

from pydantic import SecretStr
from sqlalchemy import select

from webguild.cloud import twofactor
from webguild.cloud.db import Database
from webguild.cloud.models import Organization, User
from webguild.cloud.settings import CloudSettings


def old_format(settings: CloudSettings, value: str) -> str:
    return twofactor._fernet(settings).encrypt(value.encode()).decode()


def test_new_values_use_aes_256_gcm(settings: CloudSettings) -> None:
    sealed = twofactor.encrypt(settings, "JBSWY3DPEHPK3PXP")
    assert sealed.startswith("wg2.") and "JBSWY3DP" not in sealed
    assert twofactor.encrypt(settings, "JBSWY3DPEHPK3PXP") != sealed  # fresh nonce each time
    assert twofactor.decrypt(settings, sealed) == "JBSWY3DPEHPK3PXP"


def test_old_values_still_read(settings: CloudSettings) -> None:
    assert twofactor.decrypt(settings, old_format(settings, "hello")) == "hello"


def test_tampering_or_another_key_is_refused(settings: CloudSettings) -> None:
    sealed = twofactor.encrypt(settings, "hello")
    flipped = sealed[:-2] + ("A" if sealed[-2] != "A" else "B") + sealed[-1]
    assert twofactor.decrypt(settings, flipped) is None
    other = settings.model_copy(update={"secret_key": SecretStr("another-key-entirely-123456789")})
    assert twofactor.decrypt(other, sealed) is None
    assert twofactor.decrypt(settings, "wg2.!!not-base64") is None


async def test_migrate_upgrades_old_values(db: Database, settings: CloudSettings) -> None:
    async with db.session() as s:
        org = Organization(name="Acme", paystack_email_token=old_format(settings, "tok"))
        s.add(org)
        await s.flush()
        s.add(User(org_id=org.id, email="ama@example.com", password_hash="x",
                   totp_secret=old_format(settings, "SECRET")))
        await s.commit()
    async with db.session() as s:
        assert await twofactor.upgrade_stored(s, settings) == 2
        await s.commit()
    async with db.session() as s:
        user = (await s.execute(select(User))).scalar_one()
        org = (await s.execute(select(Organization))).scalar_one()
        assert twofactor.is_current(user.totp_secret)
        assert twofactor.decrypt(settings, user.totp_secret) == "SECRET"
        assert twofactor.decrypt(settings, org.paystack_email_token) == "tok"
        assert await twofactor.upgrade_stored(s, settings) == 0  # nothing left to do
