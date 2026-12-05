from shared.models import EventBatch


def persist_batch(batch: EventBatch) -> None:
    raise NotImplementedError("N2: transaction SQLite, outbox và purge barrier")
