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

replay:
	uv run python -m office.animation in=out/audit.jsonl out=out/replay.html   # pixel replay of the latest run
	uv run python -c "import webbrowser,pathlib;webbrowser.open(pathlib.Path('out/replay.html').resolve().as_uri())"

injection-demo:
	uv run python -m office.injection_demo   # -> out/injection-demo.{jsonl,html}; record ~30s for the README clip

mutation:
	uv run mutmut run
