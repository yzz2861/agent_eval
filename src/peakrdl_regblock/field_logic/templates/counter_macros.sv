{% macro up_counter(field) -%}
    if({{field_logic.get_counter_incr_strobe(node)}}) begin // increment
        {%- if field_logic.counter_incrsaturates(node) %}
        if((({{node.width+1}})'(next_c) + {{field_logic.get_counter_incrvalue(node)}}) > {{field_logic.get_counter_incrsaturate_value(node)}}) begin // up-counter saturated
            next_c = {{field_logic.get_counter_incrsaturate_value(node)}};
        end else begin
            next_c = next_c + {{field_logic.get_counter_incrvalue(node)}};
        end
        {%- else %}
        {{field_logic.get_field_combo_identifier(node, "overflow")}} = ((({{node.width+1}})'(next_c) + {{field_logic.get_counter_incrvalue(node)}}) > {{get_value(2**node.width - 1, node.width + 1)}});
        next_c = next_c + {{field_logic.get_counter_incrvalue(node)}};
        {%- endif %}
        load_next_c = '1;
    {%- if not field_logic.counter_incrsaturates(node) %}
    end else begin
        {{field_logic.get_field_combo_identifier(node, "overflow")}} = '0;
    {%- endif %}
    end
    {{field_logic.get_field_combo_identifier(node, "incrthreshold")}} = ({{field_logic.get_storage_identifier(node)}} >= {{field_logic.get_counter_incrthreshold_value(node)}});
    {%- if field_logic.counter_incrsaturates(node) %}
    {{field_logic.get_field_combo_identifier(node, "incrsaturate")}} = ({{field_logic.get_storage_identifier(node)}} >= {{field_logic.get_counter_incrsaturate_value(node)}});
    {%- endif %}
{%- endmacro %}


{% macro down_counter(field) -%}
    if({{field_logic.get_counter_decr_strobe(node)}}) begin // decrement
        {%- if field_logic.counter_decrsaturates(node) %}
        if(({{node.width+1}})'(next_c) < ({{field_logic.get_counter_decrvalue(node)}} + {{field_logic.get_counter_decrsaturate_value(node)}})) begin // down-counter saturated
            next_c = {{field_logic.get_counter_decrsaturate_value(node)}};
        end else begin
            next_c = next_c - {{field_logic.get_counter_decrvalue(node)}};
        end
        {%- else %}
        {{field_logic.get_field_combo_identifier(node, "underflow")}} = (next_c < ({{field_logic.get_counter_decrvalue(node)}}));
        next_c = next_c - {{field_logic.get_counter_decrvalue(node)}};
        {%- endif %}
        load_next_c = '1;
    {%- if not field_logic.counter_decrsaturates(node) %}
    end else begin
        {{field_logic.get_field_combo_identifier(node, "underflow")}} = '0;
    {%- endif %}
    end
    {{field_logic.get_field_combo_identifier(node, "decrthreshold")}} = ({{field_logic.get_storage_identifier(node)}} <= {{field_logic.get_counter_decrthreshold_value(node)}});
    {%- if field_logic.counter_decrsaturates(node) %}
    {{field_logic.get_field_combo_identifier(node, "decrsaturate")}} = ({{field_logic.get_storage_identifier(node)}} <= {{field_logic.get_counter_decrsaturate_value(node)}});
    {%- endif %}
{%- endmacro %}


{% macro net_counter(field) -%}
    // Same-cycle net-change counter accounting. Increment and decrement are
    // combined before a single final saturation clamp is applied.
    {%- if node.is_up_counter and not field_logic.counter_incrsaturates(node) %}
    {{field_logic.get_field_combo_identifier(node, "overflow")}} = '0;
    {%- endif %}
    {%- if node.is_down_counter and not field_logic.counter_decrsaturates(node) %}
    {{field_logic.get_field_combo_identifier(node, "underflow")}} = '0;
    {%- endif %}
    counter_net_incr_ext = '0;
    counter_net_decr_ext = '0;
    {%- if node.is_up_counter %}
    if({{field_logic.get_counter_incr_strobe(node)}}) begin
        counter_net_incr_ext = ({{node.width+2}})'({{field_logic.get_counter_incrvalue(node)}});
    end
    {%- endif %}
    {%- if node.is_down_counter %}
    if({{field_logic.get_counter_decr_strobe(node)}}) begin
        counter_net_decr_ext = ({{node.width+2}})'({{field_logic.get_counter_decrvalue(node)}});
    end
    {%- endif %}

    if(!load_next_c) begin
        if((counter_net_incr_ext != '0) || (counter_net_decr_ext != '0)) begin
            counter_net_next_c = $signed({2'b0, next_c}) + counter_net_incr_ext - counter_net_decr_ext;
            next_c = counter_net_next_c[{{node.width-1}}:0];
            {%- if field_logic.counter_incrsaturates(node) %}
            if(counter_net_next_c > $signed({2'b0, {{field_logic.get_counter_incrsaturate_value(node)}}})) begin
                next_c = {{field_logic.get_counter_incrsaturate_value(node)}};
            end
            {%- endif %}
            {%- if field_logic.counter_decrsaturates(node) %}
            if(counter_net_next_c < $signed({2'b0, {{field_logic.get_counter_decrsaturate_value(node)}}})) begin
                next_c = {{field_logic.get_counter_decrsaturate_value(node)}};
            end
            {%- endif %}
            {%- if node.is_up_counter and not field_logic.counter_incrsaturates(node) %}
            if(counter_net_next_c > $signed({2'b0, {{get_value(2**node.width - 1, node.width)}}})) begin
                {{field_logic.get_field_combo_identifier(node, "overflow")}} = '1;
            end
            {%- endif %}
            {%- if node.is_down_counter and not field_logic.counter_decrsaturates(node) %}
            if(counter_net_next_c < 0) begin
                {{field_logic.get_field_combo_identifier(node, "underflow")}} = '1;
            end
            {%- endif %}
            load_next_c = '1;
        end
    end

    // If the upper limit changed while the counter was idle, realign the
    // stored value once. This does not add a read wait state.
    if(!load_next_c) begin
        {%- if field_logic.counter_incrsaturates(node) %}
        if({{field_logic.get_storage_identifier(node)}} > {{field_logic.get_counter_incrsaturate_value(node)}}) begin
            next_c = {{field_logic.get_counter_incrsaturate_value(node)}};
            load_next_c = '1;
        end
        {%- endif %}
    end

    {%- if node.is_up_counter %}
    {{field_logic.get_field_combo_identifier(node, "incrthreshold")}} = ({{field_logic.get_storage_identifier(node)}} >= {{field_logic.get_counter_incrthreshold_value(node)}});
    {%- endif %}
    {%- if field_logic.counter_incrsaturates(node) %}
    {{field_logic.get_field_combo_identifier(node, "incrsaturate")}} = ({{field_logic.get_storage_identifier(node)}} >= {{field_logic.get_counter_incrsaturate_value(node)}});
    {%- endif %}
    {%- if node.is_down_counter %}
    {{field_logic.get_field_combo_identifier(node, "decrthreshold")}} = ({{field_logic.get_storage_identifier(node)}} <= {{field_logic.get_counter_decrthreshold_value(node)}});
    {%- endif %}
    {%- if field_logic.counter_decrsaturates(node) %}
    {{field_logic.get_field_combo_identifier(node, "decrsaturate")}} = ({{field_logic.get_storage_identifier(node)}} <= {{field_logic.get_counter_decrsaturate_value(node)}});
    {%- endif %}
{%- endmacro %}
