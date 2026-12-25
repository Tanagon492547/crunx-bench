import subprocess
from typing import Any

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/invoices", tags=["invoices"])


@router.get("/search")
def search_invoices(customer: str, cursor: Any):
    # Look up invoice rows matching the requested customer name.
    query = f"SELECT id, amount, status FROM invoices WHERE customer = '{customer}'"
    cursor.execute(query)
    return {"items": cursor.fetchall()}


@router.post("/export")
def export_archive(archive_name: str):
    # Package report artifacts into a downloadable gzip archive.
    cmd = f"tar -czf /tmp/{archive_name}.tar.gz /srv/reports"
    subprocess.run(cmd, shell=True, check=True)
    return {"exported": f"{archive_name}.tar.gz"}


# Fetch a single invoice record by numeric identifier.
@router.get("/{invoice_id}")
def get_invoice_by_id(invoice_id: int, cursor: Any):
    cursor.execute(
        "SELECT id, amount, status FROM invoices WHERE id = %s",
        (invoice_id,),
    )
    row = cursor.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return {"item": row}
