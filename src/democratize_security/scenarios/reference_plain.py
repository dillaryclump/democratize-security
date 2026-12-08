"""Synthetic invoice API for contract v6; the application enforces organizations and roles.

Run only on loopback with a disposable synthetic database. The fixed tokens are
public fixture identities and are intentionally unsuitable for production.

Every invoice route takes the active organization from one `X-Org-ID` header.
The caller must hold a membership there: any role to read, `member` to write.
A missing, repeated, unknown or inaccessible organization is the same 404 as an
absent invoice; a viewer's write is 403.
"""

import csv
import io
import os
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Query
from fastapi.responses import JSONResponse, Response
from psycopg import Error as DatabaseError
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool, PoolTimeout
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

USERS = {
    "fixture-alice": "alice",
    "fixture-bob": "bob",
    "fixture-carol": "carol",
    "fixture-sam": "sam",
    "fixture-nina": "nina",
}
NOT_FOUND = "Not found"
Description = Annotated[StrictStr, Field(min_length=1, max_length=200)]
Amount = Annotated[StrictInt, Field(ge=0, le=1_000_000_000)]


class InvoiceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: Description
    amount_cents: Amount


class InvoiceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: Description | None = None
    amount_cents: Amount | None = None

    @model_validator(mode="after")
    def changes_something(self):
        if self.description is None and self.amount_cents is None:
            raise ValueError("Provide description or amount_cents")
        return self


def user(authorization: Annotated[list[str] | None, Header()] = None) -> str:
    # Reject ambiguity instead of picking one identity from duplicate headers.
    if not authorization or len(authorization) != 1:
        raise HTTPException(401, "Authentication required")
    value = authorization[0]
    if not value.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")
    token = value.removeprefix("Bearer ")
    if token not in USERS:
        raise HTTPException(401, "Authentication required")
    return USERS[token]


def selected(x_org_id: Annotated[list[str] | None, Header()] = None) -> str:
    # One organization per request; none or several is the same as an absent one.
    if not x_org_id or len(x_org_id) != 1:
        raise HTTPException(404, NOT_FOUND)
    return x_org_id[0]


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Only the restricted runtime DSN is available to this process.
        with ConnectionPool(
            os.environ["REFERENCE_DATABASE_URL"],
            min_size=1,
            max_size=1,
            timeout=5,
            kwargs={"row_factory": dict_row, "connect_timeout": 5},
        ) as pool:
            pool.wait(timeout=5)
            app.state.pool = pool
            yield

    app = FastAPI(title="Synthetic organization-isolation reference", lifespan=lifespan)

    @app.exception_handler(DatabaseError)
    @app.exception_handler(PoolTimeout)
    async def database_unavailable(request, error):
        # Never return SQL, connection details or invoice data.
        return JSONResponse(status_code=503, content={"detail": "Invoice service unavailable"})

    def rows(query: str, parameters: tuple) -> list[dict]:
        with app.state.pool.connection() as connection:
            return connection.execute(query, parameters).fetchall()

    def access(caller: str, organization: str, *, write: bool) -> str:
        # Looked up on every request: a revoked membership takes effect at once.
        found = rows(
            "SELECT role FROM public.memberships WHERE user_id = %s AND org_id = %s",
            (caller, organization),
        )
        if not found:
            raise HTTPException(404, NOT_FOUND)
        if write and found[0]["role"] != "member":
            raise HTTPException(403, "Write access required")
        return organization

    def reader(
        caller: Annotated[str, Depends(user)], organization: Annotated[str, Depends(selected)]
    ) -> str:
        return access(caller, organization, write=False)

    def writer(
        caller: Annotated[str, Depends(user)], organization: Annotated[str, Depends(selected)]
    ) -> str:
        return access(caller, organization, write=True)

    @app.get("/health")
    def health():
        return {"status": "ready"}

    @app.get("/invoices")
    def invoices(
        organization: Annotated[str, Depends(reader)],
        q: Annotated[str, Query(max_length=100)] = "",
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
    ):
        return rows(
            """
            SELECT id, description, amount_cents FROM public.invoices
            WHERE org_id = %s AND strpos(lower(description), lower(%s)) > 0
            ORDER BY id LIMIT %s OFFSET %s
        """,
            (organization, q, limit, offset),
        )

    @app.get("/invoices/export")
    def export(organization: Annotated[str, Depends(reader)]):
        invoices = rows(
            "SELECT id, description, amount_cents FROM public.invoices"
            " WHERE org_id = %s ORDER BY id",
            (organization,),
        )
        output = io.StringIO(newline="")
        writer_ = csv.DictWriter(output, fieldnames=["id", "description", "amount_cents"])
        writer_.writeheader()
        writer_.writerows(invoices)
        return Response(output.getvalue(), media_type="text/csv")

    @app.get("/invoices/summary")
    def summary(organization: Annotated[str, Depends(reader)]):
        (result,) = rows(
            """
            SELECT count(*) AS count, coalesce(sum(amount_cents), 0)::bigint AS total_cents
            FROM public.invoices WHERE org_id = %s
        """,
            (organization,),
        )
        return result

    @app.get("/invoices/{invoice_id}")
    def invoice(
        organization: Annotated[str, Depends(reader)],
        invoice_id: Annotated[int, Path(ge=1, le=2147483647)],
    ):
        found = rows(
            "SELECT id, description, amount_cents FROM public.invoices"
            " WHERE id = %s AND org_id = %s",
            (invoice_id, organization),
        )
        if not found:
            raise HTTPException(404, NOT_FOUND)
        return found[0]

    @app.patch("/invoices/{invoice_id}")
    def update_invoice(
        organization: Annotated[str, Depends(writer)],
        invoice_id: Annotated[int, Path(ge=1, le=2147483647)],
        changes: InvoiceUpdate,
    ):
        updated = rows(
            """
            UPDATE public.invoices
            SET description = coalesce(%s, description),
                amount_cents = coalesce(%s, amount_cents)
            WHERE id = %s AND org_id = %s
            RETURNING id, description, amount_cents
        """,
            (changes.description, changes.amount_cents, invoice_id, organization),
        )
        if not updated:
            raise HTTPException(404, NOT_FOUND)
        return updated[0]

    @app.post("/invoices", status_code=201)
    def create_invoice(organization: Annotated[str, Depends(writer)], invoice: InvoiceCreate):
        (created,) = rows(
            """
            INSERT INTO public.invoices (org_id, description, amount_cents) VALUES (%s, %s, %s)
            RETURNING id, description, amount_cents
        """,
            (organization, invoice.description, invoice.amount_cents),
        )
        return created

    return app
