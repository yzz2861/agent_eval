HRES = 30
HSCAN = 30
VRES = 13
VSCAN = 13
FRAMES = 64
FILL = 0
TOTAL = FRAMES * HSCAN * VSCAN


def is_stall(cycle):
    starts = (
        HRES,
        2 * HSCAN * HSCAN + 2 * HSCAN + HRES - 5,
        4 * HSCAN * VSCAN - 5,
    )
    return any(start <= cycle < start + 5 for start in starts)


def main():
    valid_inputs = 0
    underflows = 0
    hsync_edges = []
    vsync_edges = []
    active_positions = []
    fill_outputs = 0
    data_outputs = 0

    for input_cycle in range(TOTAL):
        if input_cycle % HSCAN < HRES:
            if is_stall(input_cycle):
                underflows += 1
            else:
                valid_inputs += 1

    for output_cycle in range(1, TOTAL + 1):
        source_cycle = output_cycle - 1
        frame = source_cycle // (HSCAN * VSCAN)
        row = (source_cycle % (HSCAN * VSCAN)) // HSCAN
        column = source_cycle % HSCAN

        if column == HSCAN - 1:
            hsync_edges.append(output_cycle)
        if column == HSCAN - 1 and row == VSCAN - 1:
            vsync_edges.append(output_cycle)
        if column < HRES:
            active_positions.append((frame, row, column))
            if is_stall(source_cycle):
                fill_outputs += 1
            else:
                data_outputs += 1

    expected_hsync = [
        (row + 1) * HSCAN + frame * HSCAN * VSCAN
        for frame in range(FRAMES)
        for row in range(VRES)
    ]
    expected_vsync = [
        (frame + 1) * HSCAN * VSCAN
        for frame in range(FRAMES)
    ]
    expected_positions = [
        (frame, row, column)
        for frame in range(FRAMES)
        for row in range(VRES)
        for column in range(HRES)
    ]

    assert hsync_edges == expected_hsync
    assert vsync_edges == expected_vsync
    assert active_positions == expected_positions
    assert underflows == 15
    assert fill_outputs == 15
    assert valid_inputs == TOTAL - underflows
    assert data_outputs == TOTAL - underflows


if __name__ == "__main__":
    main()
