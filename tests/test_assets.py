from pathlib import Path

import pytest
import typer

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from conviso.commands import assets


def test_parse_ids_removes_duplicates_and_empty_values():
    assert assets._parse_ids("1, 2,1,, 3", "--asset-ids") == ["1", "2", "3"]


def test_load_asset_ids_ignores_comments_and_duplicates(tmp_path):
    asset_ids_file = tmp_path / "asset-ids.txt"
    asset_ids_file.write_text("# production assets\n1\n2\n1\n\n", encoding="utf-8")

    assert assets._load_asset_ids(str(asset_ids_file)) == ["1", "2"]


def test_add_asset_teams_preserves_existing_teams_and_skips_noops(monkeypatch):
    requests = []

    def fake_graphql_request(query, variables, **_):
        requests.append((query, variables))
        if "query AssetTeams" in query:
            asset_id = variables["id"]
            current_teams = [{"id": "10"}] if asset_id == "1" else [{"id": "10"}, {"id": "20"}, {"id": "30"}]
            return {
                "asset": {
                    "id": asset_id,
                    "name": f"asset-{asset_id}",
                    "company": {"id": "99"},
                    "assignedTeams": current_teams,
                }
            }
        if "mutation UpdateAssetTeams" in query:
            return {"updateAsset": {"asset": {"id": variables["input"]["id"], "name": "asset"}}}
        raise AssertionError(f"Unexpected GraphQL query: {query}")

    monkeypatch.setattr(assets, "graphql_request", fake_graphql_request)

    assets.add_asset_teams(
        company_id=99,
        team_ids="20,30",
        asset_ids="1,2",
        asset_ids_file=None,
        all_assets=False,
        preview_only=False,
        force=True,
    )

    mutations = [variables for query, variables in requests if "mutation UpdateAssetTeams" in query]
    assert mutations == [{"input": {"id": "1", "companyId": 99, "teamIds": ["10", "20", "30"]}}]


def test_add_asset_teams_preview_does_not_mutate(monkeypatch):
    def fake_graphql_request(query, variables, **_):
        assert "mutation UpdateAssetTeams" not in query
        return {
            "asset": {
                "id": variables["id"],
                "name": "asset",
                "company": {"id": "99"},
                "assignedTeams": [],
            }
        }

    monkeypatch.setattr(assets, "graphql_request", fake_graphql_request)

    with pytest.raises(typer.Exit) as exc_info:
        assets.add_asset_teams(
            company_id=99,
            team_ids="20",
            asset_ids="1",
            asset_ids_file=None,
            all_assets=False,
            preview_only=True,
            force=False,
        )

    assert exc_info.value.exit_code == 0
