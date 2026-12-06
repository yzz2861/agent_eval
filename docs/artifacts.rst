Artifact Chains and Versioned Products
======================================

The artifact layer adds named, versioned intermediate products to Huey
pipelines and records the sources used by each published version. It uses the
same key/value storage APIs as task results and works with memory, file,
SQLite and Redis storage. The existing Result, ResultGroup and Huey.result
query paths remain unchanged.

Declare an output product with the artifact decorator option and its consumed
sources with consumes:

.. code-block:: python

    from huey import MemoryHuey, ArtifactRef, RetentionPolicy

    huey = MemoryHuey(immediate=True)

    @huey.task(artifact="microscopy/tiles", artifact_namespace="imaging")
    def decode(image_id):
        return ["tile-" + image_id]

    @huey.task(
        artifact="microscopy/segments",
        artifact_namespace="imaging",
        consumes=["microscopy/tiles"],
        retention=RetentionPolicy(keep_versions=10),
    )
    def segment(tiles):
        return ["segment-" + tiles[0]]

    @huey.task(
        artifact="microscopy/composite",
        artifact_namespace="imaging",
        consumes=["microscopy/segments"],
    )
    def synthesize(segments):
        return "composite-" + ",".join(segments)

    results = huey.enqueue(decode.s("IMG-001").then(segment).then(synthesize))
    print(results())

Each completed declared task stores an ArtifactRecord with its value, version,
task id, chain id, run id, digest, retention and resolved source references.
The direct predecessor in a Huey chain is linked automatically.

To replace a bad middle segment, publish a corrected value as a new version:

.. code-block:: python

    corrected = ["corrected-segment-IMG-001"]
    huey.replace_artifact(
        "microscopy/segments", corrected, namespace="imaging",
        reason="bad segment replaced after quality check")

Rerun the terminal stage with an explicit source version:

.. code-block:: python

    rerun = synthesize.s(
        corrected,
        artifact_context={
            "consumes": [ArtifactRef(
                "microscopy/segments", version=2, namespace="imaging")],
            "run_id": "corrected-middle",
        })
    huey.enqueue(rerun)

The terminal history then has two records. The first references segments
version 1 and the second references segments version 2; source refs include
digests and can retrieve the exact input value used by each run.

Retention accepts an integer count, mapping, string such as keep:5 or
age:86400, or RetentionPolicy. Pinned versions and versions referenced by
retained lineage are protected by default:

.. code-block:: python

    huey.apply_artifact_retention(
        "microscopy/segments",
        RetentionPolicy(keep_versions=5, max_age=604800),
        namespace="imaging")

ArtifactChain provides a declarative helper for stage names, artifacts and
pinned reruns:

.. code-block:: python

    from huey import ArtifactChain

    chain = ArtifactChain(huey, namespace="imaging")
    chain.add_stage("decode", decode, artifact="microscopy/tiles")
    chain.add_stage("segment", segment, artifact="microscopy/segments",
                    consumes=["microscopy/tiles"])
    chain.add_stage("synthesize", synthesize,
                    artifact="microscopy/composite",
                    consumes=["microscopy/segments"])
    chain.run("IMG-001", run_id="run-001")
    chain.replace("segment", corrected)
    chain.rerun("synthesize", source_versions={"segment": 2},
                run_id="run-002")
    print(chain.history("synthesize"))
