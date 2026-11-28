--------------------------------------
B616: confidential_metadata
--------------------------------------

.. automodule:: bandit.plugins.confidential_metadata
   :no-index:

The check is declaration driven.  It does not infer privacy from names or
scan every string in a file.  Only fields listed in ``privacy_fields`` become
sources, and only calls listed in ``public_interfaces`` become reportable
sinks.

Values produced from a confidential source stay confidential.  This includes
renamed fields in restructured dictionaries, hashes and other summaries.  A
call that is not known to preserve the restriction is retained as a review
item unless the project explicitly declares it as a ``safe_transforms``
declassification point.

Sample report
-------------

The sample report below comes from ``examples/confidential_metadata.py``.  The
``record["phone"]`` field is deleted before ``publish_summary`` is called, but
``phone_token`` was derived from it earlier.  The report therefore keeps one
review item and explains that deleting the original field does not clear the
derived value.

.. code-block:: text

    # Confidential metadata report

    Findings: 1
    Needs review: 1

    Review required: derived data carrying 'phone' reaches public interface
    'publish_summary', but the transformation through 'summarize_phone' is not
    fully known. Removing the original field alone cannot prove
    declassification.

Generate the report with::

    bandit-confidential-report -c examples/confidential_metadata.yaml \
        examples/confidential_metadata.py -f markdown
