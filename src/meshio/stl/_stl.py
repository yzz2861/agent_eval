"""
I/O for the STL format, cf.
<https://en.wikipedia.org/wiki/STL_(file_format)>.
"""

from __future__ import annotations

import os

import numpy as np

from ..__about__ import __version__
from .._common import warn
from .._exceptions import ReadError
from .._files import open_file
from .._helpers import register_format
from .._mesh import CellBlock, Mesh
from ._stream import (
    attribute_words_from_mesh,
    export_binary_faces,
    filter_binary_faces,
    iter_binary_faces,
    write_binary_faces,
)

__all__ = [
    "read",
    "write",
    "select_triangle_faces",
    "iter_binary_faces",
    "export_binary_faces",
    "filter_binary_faces",
    "write_binary_faces",
]


def read(filename, preserve_attributes: bool = False, **kwargs):
    attribute_aliases = (
        "keep_attributes",
        "save_attributes",
        "read_attributes",
        "with_attributes",
        "include_attributes",
    )
    for alias in attribute_aliases:
        if alias in kwargs:
            preserve_attributes = bool(kwargs.pop(alias))
    if kwargs:
        raise TypeError(
            "read() got unexpected keyword arguments: " + repr(sorted(kwargs))
        )

    with open_file(filename, "rb") as f:
        # Checking if the file is ASCII format is normally done by checking if the
        # first 5 characters of the header is "solid".
        # ```
        # header = f.read(80).decode()
        # ```
        # Unfortunately, there are mesh files out there which are binary and still put
        # "solid" there.
        # A suggested alternative is to pretend the file is binary, read the
        # num_triangles and see if it matches the file size
        # (https://stackoverflow.com/a/7394842/353337).
        filesize_bytes = os.path.getsize(filename)
        if filesize_bytes < 80:
            return _read_ascii(f)

        f.read(80)
        num_triangles = int(np.fromfile(f, count=1, dtype="<u4")[0])
        # for each triangle, one has 3 float32 (facet normal), 9 float32 (facet),
        # and 1 int16 (attribute count), 50 bytes in total
        if 84 + num_triangles * 50 == filesize_bytes:
            return _read_binary(
                f,
                num_triangles,
                preserve_attributes=preserve_attributes,
            )

        # rewind and skip header
        f.seek(0)
        f.readline()
        return _read_ascii(f)


# np.loadtxt is super slow
# Code adapted from <https://stackoverflow.com/a/8964779/353337>.
def iter_loadtxt(
    infile,
    skiprows: int = 0,
    comments: str | tuple[str, ...] = "#",
    dtype=float,
    usecols: tuple[int] | None = None,
):
    def iter_func():
        items = None
        for _ in range(skiprows):
            try:
                next(infile)
            except StopIteration:
                raise ReadError("EOF Skipped too many rows")

        for line in infile:
            line = line.decode().strip()
            if line.startswith(comments):
                continue
            # remove all text
            items = line.split()[-3:]
            usecols_ = range(len(items)) if usecols is None else usecols
            for idx in usecols_:
                yield dtype(items[idx])

        if items is None:
            iter_loadtxt.rowlength = 3
            return

        iter_loadtxt.rowlength = len(items) if usecols is None else len(usecols)

    data = np.fromiter(iter_func(), dtype=dtype)
    return data.reshape((-1, iter_loadtxt.rowlength))


def _read_ascii(f):
    # The file has the form
    # ```
    # solid foo
    #   facet normal 0.455194 -0.187301 -0.870469
    #    outer loop
    #     vertex 266.36 234.594 14.6145
    #     vertex 268.582 234.968 15.6956
    #     vertex 267.689 232.646 15.7283
    #    endloop
    #   endfacet
    #   # [...] more facets [...]
    # endsolid
    # ```
    # In the interest of speed, don't verify the format and instead just skip the text.

    # TODO Pandas is MUCH faster than numpy for i/o, see
    # <https://stackoverflow.com/a/18260092/353337>.
    # import pandas
    # data = pandas.read_csv(
    #     f,
    #     skiprows=lambda row: row == 0 or (row - 1) % 7 in [0, 1, 5, 6],
    #     skipfooter=1,
    #     usecols=(1, 2, 3),
    # )

    # np.loadtxt is super slow
    # data = np.loadtxt(
    #     f,
    #     comments=["solid", "facet", "outer loop", "endloop", "endfacet", "endsolid"],
    #     usecols=(1, 2, 3),
    # )
    data = iter_loadtxt(
        f,
        comments=("solid", "outer loop", "endloop", "endfacet", "endsolid"),
        # usecols=(1, 2, 3),
    )

    if data.shape[0] % 4 != 0:
        raise ReadError()

    # split off the facet normals
    facet_rows = np.zeros(len(data), dtype=bool)
    facet_rows[0::4] = True
    facet_normals = data[facet_rows]
    data = data[~facet_rows]

    if data.shape[0] == 0:
        points = []
        cells = {}
        cell_data = {}
    else:
        facets = np.split(data, data.shape[0] // 3)
        points, cells = data_from_facets(facets)
        cell_data = {"facet_normals": [facet_normals]}

    return Mesh(points, cells, cell_data=cell_data)


def data_from_facets(facets):
    # Now, all facets contain the point coordinate. Try to identify individual points
    # and build the data arrays.
    if len(facets) == 0:
        points = np.empty((0, 3), dtype=float)
        cells = []
    else:
        pts = np.concatenate(facets)
        # TODO equip `unique()` with a tolerance
        # Use return_index so we can use sort on `idx` such that the order is
        # preserved; see <https://stackoverflow.com/a/15637512/353337>.
        _, idx, inv = np.unique(pts, axis=0, return_index=True, return_inverse=True)
        k = np.argsort(idx)
        points = pts[idx[k]]
        inv_k = np.argsort(k)
        cells = [CellBlock("triangle", inv_k[inv].reshape(-1, 3))]
    return points, cells


def _read_binary(f, num_triangles: int, preserve_attributes: bool = False):
    # for each triangle, one has 3 float32 (facet normal), 9 float32 (facet), and 1
    # int16 (attribute count)
    out = np.fromfile(
        f,
        count=num_triangles,
        dtype=np.dtype(
            [("normal", "<f4", (3,)), ("facet", "<f4", (3, 3)), ("attr count", "<i2")]
        ),
    )
    # The geometry remains the lightweight NumPy entry point.  The optional
    # attribute path keeps the original two tail bytes aligned with each
    # physical face, including repeated triangles with different codes.
    facets = out["facet"]

    points, cells = data_from_facets(facets)
    if not preserve_attributes:
        return Mesh(points, cells)

    attribute_words = np.asarray(out["attr count"], dtype="<u2")
    face_indices = np.arange(num_triangles, dtype=np.int64)
    byte_offsets = 84 + face_indices * 50
    attribute_bytes = np.array(
        [int(word).to_bytes(2, byteorder="little") for word in attribute_words],
        dtype=object,
    )
    cell_data = {
        "stl:attribute": [attribute_words],
        "stl_attributes": [attribute_words],
        "stl:material_code": [attribute_words],
        "stl:attribute_bytes": [attribute_bytes],
        "stl:face_index": [face_indices],
        "stl_record_index": [face_indices],
        "stl:byte_offset": [byte_offsets],
        "stl_byte_offset": [byte_offsets],
    }
    return Mesh(points, cells, cell_data=cell_data)


def write(
    filename,
    mesh,
    binary=False,
    preserve_attributes: bool | str = "auto",
    attribute_key: str | None = None,
    **kwargs,
):
    attribute_aliases = {
        "keep_attributes": "preserve_attributes",
        "save_attributes": "preserve_attributes",
        "write_attributes": "preserve_attributes",
        "include_attributes": "preserve_attributes",
    }
    for alias in attribute_aliases:
        if alias in kwargs:
            preserve_attributes = kwargs.pop(alias)
    if kwargs:
        raise TypeError(
            "write() got unexpected keyword arguments: " + repr(sorted(kwargs))
        )

    if "triangle" not in {block.type for block in mesh.cells}:
        warn("STL can only write triangle cells. No triangle cells found.")
    if len(mesh.cells) > 1:
        invalid = {block.type for block in mesh.cells if block.type != "triangle"}
        invalid = ", ".join(invalid)
        warn(f"STL can only write triangle cells. Discarding {invalid}.")

    if mesh.points.shape[1] == 2:
        warn(
            "STL requires 3D points, but 2D points given. Appending 0 third component."
        )
        points = np.column_stack([mesh.points, np.zeros_like(mesh.points[:, 0])])
    else:
        points = mesh.points

    pts = points[mesh.get_cells_type("triangle")]
    if "facet_normals" in mesh.cell_data:
        normals = mesh.get_cell_data("facet_normals", "triangle")
    else:
        normals = np.cross(pts[:, 1] - pts[:, 0], pts[:, 2] - pts[:, 0])
        nrm = np.sqrt(np.einsum("ij,ij->i", normals, normals))
        normals = (normals.T / nrm).T

    fun = _write_binary if binary else _write_ascii
    attribute_words = attribute_words_from_mesh(
        mesh,
        len(pts),
        preserve=preserve_attributes,
        key=attribute_key,
    )
    fun(filename, pts, normals, attribute_words)


def select_triangle_faces(mesh: Mesh, indices, *, merge_points: bool = False) -> Mesh:
    """Select triangle rows while carrying aligned STL face data.

    The returned cell block keeps the requested row order.  When
    merge_points is true, selected geometry is rebuilt and deduplicated;
    cell-data rows are sliced in the same order as the selected faces.
    """
    triangle_blocks = [block for block in mesh.cells if block.type == "triangle"]
    if not triangle_blocks:
        raise ValueError("Mesh has no triangle cell block")
    if len(triangle_blocks) > 1:
        raise ValueError("select_triangle_faces supports one triangle cell block")

    block = triangle_blocks[0]
    selected_indices = np.asarray(indices, dtype=np.int64)
    if selected_indices.size and (
        selected_indices.min() < 0 or selected_indices.max() >= len(block.data)
    ):
        raise IndexError("Face selection indices are outside the triangle block")

    selected_connectivity = block.data[selected_indices]
    block_position = mesh.cells.index(block)
    cell_data = {}
    for name, data_blocks in mesh.cell_data.items():
        if len(data_blocks) == len(mesh.cells):
            cell_data[name] = [
                np.asarray(data_blocks[block_position])[selected_indices]
            ]

    if merge_points:
        facets = mesh.points[selected_connectivity]
        points, merged_cells = data_from_facets(facets)
        cells = merged_cells
        point_data = {}
    else:
        points = mesh.points
        cells = [CellBlock("triangle", selected_connectivity)]
        point_data = mesh.point_data

    return Mesh(
        points,
        cells,
        point_data=point_data,
        cell_data=cell_data,
        field_data=mesh.field_data,
        info=mesh.info,
    )


def _write_ascii(filename, pts, normals, attribute_words=None):
    with open_file(filename, "w") as fh:
        fh.write("solid\n")
        for local_pts, normal in zip(pts, normals):
            out = (
                "\n".join(
                    [
                        "facet normal {} {} {}".format(*normal),
                        " outer loop",
                        "  vertex {} {} {}".format(*local_pts[0]),
                        "  vertex {} {} {}".format(*local_pts[1]),
                        "  vertex {} {} {}".format(*local_pts[2]),
                        " endloop",
                        "endfacet",
                    ]
                )
                + "\n"
            )
            fh.write(out)
        fh.write("endsolid\n")


def _write_binary(filename, pts, normals, attribute_words=None):
    with open_file(filename, "wb") as fh:
        # 80 character header data
        msg = f"This file was generated by meshio v{__version__}."
        msg += (79 - len(msg)) * "X"
        msg += "\n"
        fh.write(msg.encode())

        fh.write(np.array(len(pts)).astype("<u4"))

        dtype = np.dtype(
            [
                ("normal", ("<f4", 3)),
                ("points", ("<f4", (3, 3))),
                ("attr", "<u2"),
            ]
        )
        a = np.empty(len(pts), dtype=dtype)
        a["normal"] = normals
        a["points"] = pts
        if attribute_words is None:
            a["attr"] = 0
        else:
            a["attr"] = np.asarray(attribute_words, dtype="<u2")
        a.tofile(fh)


register_format("stl", [".stl"], read, {"stl": write})
