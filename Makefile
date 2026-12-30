demo:
	uv run python -m office.demo

demo-nomodel:
	uv run python -m office.demo --no-model

test:
	uv run pytest -q

differential:
	uv run python -m office.differential 100000

load:
	uv run python -m office.load 1000

bench:
	uv run python -m office.bench 10

living:
	uv run python -m office.living          # long-running agents + employees + events (needs a model)

living-nomodel:
	uv run python -m office.living --no-model

animation:
	uv run python -m office.animation       # out/audit.jsonl -> out/animation.html (pixel replay)

mutation:
	uv run mutmut run
