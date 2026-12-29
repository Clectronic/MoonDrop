struct Vertex { float4 pos:SV_Position; float2 uv:TEXCOORD0; };
Vertex main(uint index: SV_VertexID) {
    Vertex v;
    v.uv = float2((index<<1)&2, index&2);
    v.pos = float4(v.uv*float2(2,-2)+float2(-1,1),0,1);
    return v;
}