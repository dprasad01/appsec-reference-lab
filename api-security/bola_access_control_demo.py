"""Broken Object Level Authorization (BOLA / IDOR) reference comparison."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    user_id: str
    role: str = "user"


@dataclass(frozen=True)
class Invoice:
    invoice_id: str
    owner_id: str
    amount_cents: int
    summary: str


MOCK_INVOICES: dict[str, Invoice] = {
    "inv-100": Invoice("inv-100", owner_id="u-alice", amount_cents=4900, summary="Starter plan"),
    "inv-200": Invoice("inv-200", owner_id="u-bob", amount_cents=19900, summary="Team plan"),
}


def vulnerable_get_invoice(invoice_id: str) -> Invoice | None:
    """VULNERABLE anti-pattern — DO NOT USE in production code.

    Looks up the object solely by client-supplied ID without checking caller identity.
    """
    return MOCK_INVOICES.get(invoice_id)


def secure_get_invoice(caller: User, invoice_id: str) -> Invoice:
    """SECURE implementation enforcing object-level ownership or admin role."""
    invoice = MOCK_INVOICES.get(invoice_id)
    if invoice is None:
        raise LookupError("Invoice not found.")

    if invoice.owner_id != caller.user_id and caller.role != "admin":
        raise PermissionError("Caller is not authorized to access this invoice.")

    return invoice


if __name__ == "__main__":
    alice = User(user_id="u-alice", role="user")
    admin = User(user_id="u-admin", role="admin")

    print("Vulnerable lookup (alice reading bob's inv-200):", vulnerable_get_invoice("inv-200"))
    print("Secure lookup (alice reading own inv-100):      ", secure_get_invoice(alice, "inv-100"))
    try:
        secure_get_invoice(alice, "inv-200")
    except PermissionError as exc:
        print("Secure lookup (alice reading bob's inv-200):     BLOCKED -", exc)
    print("Secure lookup (admin reading bob's inv-200):      ", secure_get_invoice(admin, "inv-200"))
