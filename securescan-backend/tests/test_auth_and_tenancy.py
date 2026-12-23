import pyotp
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_register_login_mfa_and_tenant_isolation(client: AsyncClient):
    # 1. Register User A in Org A
    reg_a = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@nubicus.example",
            "full_name": "Alice Security",
            "password": "StrongPassword!2026",
            "organization_name": "Nubicus Alpha",
        },
    )
    assert reg_a.status_code == 201
    data_a = reg_a.json()
    token_a = data_a["access_token"]
    org_a_id = data_a["organizations"][0]["id"]
    assert "securescan_access" in reg_a.cookies

    # 2. Add and verify a website in Org A
    create_site = await client.post(
        f"/api/v1/organizations/{org_a_id}/websites",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "domain": "portal.example.com",
            "base_url": "https://portal.example.com",
            "detected_framework": "Laravel / PHP",
        },
    )
    assert create_site.status_code == 201
    site = create_site.json()
    assert site["verification_status"] == "pending"
    assert site["challenge_token"].startswith("securescan-verify=")

    verify_site = await client.post(
        f"/api/v1/organizations/{org_a_id}/websites/{site['id']}/verify",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert verify_site.status_code == 200
    assert verify_site.json()["verification_status"] == "verified"

    # 3. Dashboard overview reflects the verified website
    overview = await client.get(
        f"/api/v1/organizations/{org_a_id}/dashboard/overview",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert overview.status_code == 200
    assert overview.json()["websites_count"] == 1
    assert overview.json()["verified_websites_count"] == 1

    # 4. Register User B in Org B and verify strict tenant isolation (403 on Org A)
    reg_b = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@other.example",
            "full_name": "Bob External",
            "password": "AnotherStrongPassword!2026",
            "organization_name": "Other Corp",
        },
    )
    assert reg_b.status_code == 201
    token_b = reg_b.json()["access_token"]

    cross_tenant = await client.get(
        f"/api/v1/organizations/{org_a_id}/websites",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert cross_tenant.status_code == 403

    # 5. Setup & enforce MFA on Alice
    mfa_setup = await client.post(
        "/api/v1/auth/mfa/setup",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert mfa_setup.status_code == 200
    secret = mfa_setup.json()["secret"]
    totp_code = pyotp.TOTP(secret).now()

    mfa_enable = await client.post(
        "/api/v1/auth/mfa/enable",
        headers={"Authorization": f"Bearer {token_a}"},
        json={"code": totp_code},
    )
    assert mfa_enable.status_code == 200
    assert mfa_enable.json()["mfa_enabled"] is True

    # Login without MFA code must fail
    login_no_mfa = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@nubicus.example", "password": "StrongPassword!2026"},
    )
    assert login_no_mfa.status_code == 401

    # Login with valid MFA code succeeds
    login_with_mfa = await client.post(
        "/api/v1/auth/login",
        json={
            "email": "alice@nubicus.example",
            "password": "StrongPassword!2026",
            "mfa_code": pyotp.TOTP(secret).now(),
        },
    )
    assert login_with_mfa.status_code == 200
