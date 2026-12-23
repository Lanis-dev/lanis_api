import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from api import api, feedback_db


def test_survey_cutoff_and_completion(tmp_path, monkeypatch):
    monkeypatch.setattr(feedback_db, "DB_PATH", tmp_path / "feedback.db")
    auth = SimpleNamespace(user_id="one", school_id="123", username="test")
    user = SimpleNamespace(first_seen=datetime.utcnow() - timedelta(hours=71))
    monkeypatch.setattr(api.user_metrics_db, "get_user", AsyncMock(return_value=user))
    answers = api.ExperienceSurvey(
        design=5, speed=4, usability=3, clarity=8, reliability=9, satisfaction=10, issues=["Nichts davon"],
        ranking=["Design", "Tempo", "Module", "App-Installation", "Bedienung", "Benachrichtigungen", "Zusatzfunktionen"],
    )

    async def run():
        await feedback_db.initialize()
        assert not (await api.experience_status(auth))["due"]
        with pytest.raises(HTTPException) as error:
            await api.submit_experience(answers, auth)
        assert error.value.status_code == 403
        user.first_seen -= timedelta(hours=2)
        assert (await api.experience_status(auth))["due"]
        for changes in [
            {"issues": ["Nichts davon", "Sonstiges"]},
            {"ranking": ["Tempo"] * 7},
            {"issues": ["Sonstiges"] * 2},
        ]:
            with pytest.raises(HTTPException) as invalid:
                await api.submit_experience(answers.model_copy(update=changes), auth)
            assert invalid.value.status_code == 422
        await asyncio.gather(*(api.submit_experience(answers, auth) for _ in range(2)))
        assert not (await api.experience_status(auth))["due"]
        assert not await feedback_db.survey_completed("two")
        async with feedback_db.aiosqlite.connect(feedback_db.DB_PATH) as db:
            rows = await db.execute_fetchall("SELECT details FROM feedback_reports")
            assert len(rows) == 1
            assert "Gesamtzufriedenheit 10/10" in rows[0][0]
            assert "Design > Tempo > Module > App-Installation" in rows[0][0]

    asyncio.run(run())
