"""python -m tools.export_contracts, chạy tại gốc repo."""
import inspect
import json
from pathlib import Path

from server.app import create_app
from shared import models
from tests.fixtures.examples import EXAMPLES

ROOT = Path(__file__).resolve().parents[1]


def validated_examples():
    output = {}
    for name, value in EXAMPLES.items():
        model = getattr(models, name)
        output[name] = model.model_validate(value).model_dump(mode="json")
    return output


def reference_text(spec, examples):
    lines = ["# API reference sinh từ router và DTO", "",
             "Tạo lại bằng `python -m tools.export_contracts`. Ví dụ là fixture, chưa phải kết quả chạy nghiệp vụ. Input/output required/optional và kiểu chi tiết xem [OpenAPI](openapi.json).",
             "", "| Method/path | Owner | Caller | Auth và ownership | Input -> Output |", "|---|---|---|---|---|"]
    details = []
    for path, path_item in spec["paths"].items():
        for method, op in path_item.items():
            contract = op.get("x-contract")
            if contract is None:
                continue
            request_schema = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
            response_schema = op["responses"]["200"]["content"]["application/json"]["schema"]
            request_name = request_schema.get("$ref", "").split("/")[-1]
            response_name = response_schema["$ref"].split("/")[-1]
            lines.append(f'| `{method.upper()} {path}` | {contract["owner"]} | {contract["caller"]} | {contract["auth"]}; {contract["checks"]} | {request_name or "Không body"} -> {response_name} |')
            details.extend(["", f'## {method.upper()} {path}', "",
                            f'Owner {contract["owner"]}. Caller {contract["caller"]}. Auth `{contract["auth"]}`. {contract["checks"]}.', "",
                            f'Timeout {contract["timeout_sec"]}s. Retry/idempotency — {contract["retry"]}. Schema {contract["schema_version"]}.', "",
                            "Các tham số ngoài body", "", "```json", json.dumps(op.get("parameters", []), ensure_ascii=False, indent=2), "```", "",
                            "Body request minh họa", "", "```json", json.dumps(examples.get(request_name), ensure_ascii=False, indent=2), "```", "",
                            "Response 200 minh họa. " + ("Logic N3 đã hiện thực, cần adapter/auth N1 để chạy live." if contract.get("implemented") else "Route đang chờ hiện thực, trả501."), "", "```json", json.dumps(examples[response_name], ensure_ascii=False, indent=2), "```", "",
                            "Status/error đã khai báo", "", ", ".join(f'{code} {meta["description"]}' for code,meta in op["responses"].items()), ""])
    return "\n".join(lines + details).rstrip() + "\n"


def export():
    spec = create_app().openapi()
    examples = validated_examples()
    schemas = {name: cls.model_json_schema() for name,cls in vars(models).items()
               if inspect.isclass(cls) and issubclass(cls, models.DTO) and cls.__module__ == models.__name__}
    outputs = {
        ROOT / "docs/openapi.json": spec,
        ROOT / "docs/examples.json": examples,
        ROOT / "docs/schemas.json": schemas,
        ROOT / "data/domain_record.schema.json": models.DomainRecord.model_json_schema(),
    }
    for path, value in outputs.items():
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (ROOT / "docs/API_REFERENCE.md").write_text(reference_text(spec, examples), encoding="utf-8")
    print(f"Exported {len(spec['paths'])} HTTP paths and {len(examples)} validated examples")


if __name__ == "__main__":
    export()
