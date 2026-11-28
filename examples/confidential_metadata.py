from reporting import publish_summary
from reporting import summarize_phone


def build_public_summary(record):
    summary = {
        "display_name": record["name"],
        "phone_token": summarize_phone(record["phone"]),
    }

    # The source field is gone from the payload, but phone_token was derived
    # before this deletion and still inherits the restriction.
    del record["phone"]
    publish_summary(summary)
