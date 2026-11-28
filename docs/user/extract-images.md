# Extract Images

```{note}
In order to use the following code you need to install optional
dependencies, see [installation guide](installation.md).
```

Every page of a PDF document can contain an arbitrary number of images.
The names of the files may not be unique.

```{warning}
The names can contain arbitrary characters. Please make sure to sanitize them before
using them to write the file content to the disk for example.
```

```{testsetup}
pypdf_test_setup("user/extract-images", {
    "example.pdf": "../resources/example.pdf",
})
```

```{testcode}
from pypdf import PdfReader

reader = PdfReader("example.pdf")

page = reader.pages[0]

for i, image_file_object in enumerate(page.images):
    file_name = "out-image-" + str(i) + "-" + image_file_object.name
    image_file_object.image.save(file_name)
```

## Image usage and preservation evidence

`page.images` de-duplicates image resources. When the same original raster is
painted several times, use `page.image_evidence` to keep every actual placement
separate and to see the page-space region that each placement covers:

```python
reader = PdfReader("evidence.pdf")
page = reader.pages[0]

for occurrence in page.image_evidence:
    print(occurrence.raster_identifier)
    print(occurrence.page_number, occurrence.visible_bbox)
    print(occurrence.preservation_ratio)
    print(occurrence.physical_preservation_ratio)
```

An `ImageFile` obtained from `page.images` also exposes `usages`, `bboxes`,
`raster_id` and `all_pages` as a convenience view over the same evidence.

`visible_bbox` is the confirmed page-space region after clipping. If a path,
form matrix or graphics state cannot be interpreted without guessing, the
occurrence has `geometry_confirmed == False` or `clip.status == "unknown"` and
the region/ratio values are `None`.

Resources that are declared in `/Resources` but never painted are listed under
`page.image_evidence.unreferenced_images`; they never appear as occurrences.

For a whole document, `reader.image_evidence` keeps the page reports and groups
usages by original raster:

```python
report = reader.image_evidence
for image in report.images:
    print(image.raster_id, image.page_numbers)
    print(image.common_page_numbers, image.overlap_reasons)
    for location in image.usage_locations:
        print(location)
```

`common_page_numbers` is the intersection of the page sets of the resource
usages that share one original raster. When several such usages overlap on the
same page, each `OverlapEvidence` records the confirmed intersection polygon,
bounding box, area and a reason. `storage_preservation_ratio` is `1 / n` for
`n` usages of one physical raster; it never implies that a reference can be
discarded, because every page location remains a separate occurrence.

## Other images

Some other objects can contain images, such as stamp annotations.

You can extract the image from the annotation with the following code:

```{testcode}
from pypdf import PdfReader

reader = PdfReader("example.pdf")
im = (
    reader.pages[0]["/Annots"][4]["/Parent"]
    .get_object()["/AP"]["/N"]["/Resources"]["/XObject"]["/Im4"]
    .decode_as_image()
)

im.save("out-annotation-image.png")
```

## Error handling

Iterating over `page.images` directly will raise an exception on the first issue.
If you expect some more or less broken PDF files, but still want to retrieve as many images as possible,
consider making this a multistep process:

```{testcode}
from pypdf import PdfReader

reader = PdfReader("example.pdf")

for page in reader.pages:
    for name in page.images.keys():
        try:
            # Try to retrieve actual image.
            image = page.images[name]
        except Exception as exception:
            # Handle exceptions.
            pass
```
