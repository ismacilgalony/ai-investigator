import os
import re
import secrets
import tempfile
from contextlib import contextmanager
from pathlib import Path

from filelock import FileLock, Timeout
from pydantic import ValidationError

from investigator.errors import InvestigatorError
from investigator.models import Config, Run, Sources, now

RUN_ID = re.compile(r"inc-\d{8}-\d{6}-[0-9a-f]{6}")


class Store:
    def __init__(self, root: Path):
        self.root = root

    def directory(self, run_id: str) -> Path:
        if not RUN_ID.fullmatch(run_id):
            raise InvestigatorError(f"Invalid run id: {run_id}")
        return self.root / run_id

    def create(self, title: str, config: Config, sources: Sources) -> Run:
        created = now()
        run_id = f"inc-{created:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"
        run = Run(id=run_id, title=title, created_at=created, config=config, sources=sources)
        self.directory(run_id).mkdir(parents=True, mode=0o700)
        self.save(run)
        return run

    def write(self, run_id: str, name: str, content: str) -> Path:
        directory = self.directory(run_id)
        descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=f".{name}-")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                file.write(content)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, directory / name)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        return directory / name

    def save(self, run: Run) -> None:
        self.write(run.id, "state.json", run.model_dump_json(indent=2))

    def load(self, run_id: str) -> Run:
        path = self.directory(run_id) / "state.json"
        try:
            return Run.model_validate_json(path.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            raise InvestigatorError(f"No such run: {run_id}") from error
        except ValidationError as error:
            raise InvestigatorError(f"The saved state for {run_id} is damaged") from error

    def list(self) -> list[Run]:
        if not self.root.is_dir():
            return []
        names = sorted(path.name for path in self.root.iterdir() if RUN_ID.fullmatch(path.name))
        return [self.load(name) for name in names]

    @contextmanager
    def lock(self, run_id: str):
        directory = self.directory(run_id)
        if not directory.is_dir():
            raise InvestigatorError(f"No such run: {run_id}")
        lock = FileLock(directory / "run.lock")
        try:
            lock.acquire(timeout=0)
        except Timeout as error:
            raise InvestigatorError(f"{run_id} is in use by another process") from error
        try:
            yield
        finally:
            lock.release()
