from __future__ import annotations

import time

from app.core.config import settings
from app.core.db import Database, database
from app.core.models import CreateTargetRequest, ScanReport, TargetApplication
from app.demo.seed_data import get_demo_targets

DEMO_SEEDED_KEY = "demo_seeded"


class StoreCapacityError(RuntimeError):
    pass


class SqliteStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def seed_demo_data(self) -> None:
        """Insert the demo targets once; deleting them later must not bring them back on restart."""
        if not settings.seed_demo_data:
            return
        with self._db.transaction() as conn:
            if conn.execute("SELECT 1 FROM meta WHERE key = ?", (DEMO_SEEDED_KEY,)).fetchone():
                return
            for target in get_demo_targets():
                conn.execute(
                    "INSERT OR IGNORE INTO targets (id, payload, created_at) VALUES (?, ?, ?)",
                    (target.id, target.model_dump_json(), time.time()),
                )
            conn.execute("INSERT INTO meta (key, value) VALUES (?, '1')", (DEMO_SEEDED_KEY,))

    def list_targets(self) -> list[TargetApplication]:
        rows = self._db.query("SELECT payload FROM targets ORDER BY created_at, id")
        return [TargetApplication.model_validate_json(row["payload"]) for row in rows]

    def count_targets(self) -> int:
        return self._db.query("SELECT COUNT(*) FROM targets")[0][0]

    def get_target(self, target_id: str) -> TargetApplication | None:
        rows = self._db.query("SELECT payload FROM targets WHERE id = ?", (target_id,))
        return TargetApplication.model_validate_json(rows[0]["payload"]) if rows else None

    def create_target(self, base_id: str, payload: CreateTargetRequest) -> TargetApplication:
        with self._db.transaction() as conn:
            if conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0] >= settings.max_targets:
                raise StoreCapacityError(f"Target limit reached ({settings.max_targets})")
            target_id = base_id
            counter = 2
            while conn.execute("SELECT 1 FROM targets WHERE id = ?", (target_id,)).fetchone():
                target_id = f"{base_id}-{counter}"
                counter += 1
            target = TargetApplication(id=target_id, **payload.model_dump())
            conn.execute(
                "INSERT INTO targets (id, payload, created_at) VALUES (?, ?, ?)",
                (target_id, target.model_dump_json(), time.time()),
            )
            return target

    def delete_target(self, target_id: str) -> bool:
        # Scan reports are removed by the ON DELETE CASCADE foreign key.
        return self._db.execute("DELETE FROM targets WHERE id = ?", (target_id,)) > 0

    def save_scan(self, report: ScanReport) -> ScanReport:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO scans (scan_id, target_id, created_at, payload) VALUES (?, ?, ?, ?)",
                (report.scan_id, report.target_id, report.created_at.timestamp(), report.model_dump_json()),
            )
            conn.execute(
                "DELETE FROM scans WHERE target_id = ? AND scan_id NOT IN ("
                " SELECT scan_id FROM scans WHERE target_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?)",
                (report.target_id, report.target_id, settings.max_scans_per_target),
            )
        return report

    def get_scan(self, scan_id: str) -> ScanReport | None:
        rows = self._db.query("SELECT payload FROM scans WHERE scan_id = ?", (scan_id,))
        return ScanReport.model_validate_json(rows[0]["payload"]) if rows else None

    def list_scans(self, latest_only: bool = False) -> list[ScanReport]:
        sql = "SELECT payload FROM scans s"
        if latest_only:
            sql += (
                " WHERE s.rowid = (SELECT rowid FROM scans WHERE target_id = s.target_id"
                " ORDER BY created_at DESC, rowid DESC LIMIT 1)"
            )
        rows = self._db.query(sql + " ORDER BY s.created_at DESC, s.rowid DESC")
        return [ScanReport.model_validate_json(row["payload"]) for row in rows]

    def count_scans(self) -> int:
        return self._db.query("SELECT COUNT(*) FROM scans")[0][0]

    def targets_without_scans(self) -> list[TargetApplication]:
        rows = self._db.query(
            "SELECT payload FROM targets t WHERE NOT EXISTS (SELECT 1 FROM scans WHERE target_id = t.id)"
        )
        return [TargetApplication.model_validate_json(row["payload"]) for row in rows]


store = SqliteStore(database)
