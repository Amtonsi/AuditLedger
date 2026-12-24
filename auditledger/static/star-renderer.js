const CORE_VERTEX = `#version 300 es
void main() {
  vec2 point = vec2(float((gl_VertexID << 1) & 2), float(gl_VertexID & 2));
  gl_Position = vec4(point * 2.0 - 1.0, 0.0, 1.0);
}`;

const CORE_FRAGMENT = `#version 300 es
precision highp float;

uniform vec3 u_core;
uniform float u_resolution;
out vec4 outColor;

void main() {
  vec2 point = 2.0 * gl_FragCoord.xy / u_resolution - 1.0;
  float radius = length(point) / u_core.z;
  float angle = atan(point.y, point.x);
  float pulse = u_core.y;
  float time = u_core.x;
  float haze = exp(-5.7 * radius) * (0.4 + 0.13 * sin(angle * 5.0 + radius * 13.0 - time * 0.5));
  float corona = exp(-18.0 * radius) * (0.73 + 0.27 * sin(angle * 8.0 - radius * 16.0 + time));
  float center = 1.0 - smoothstep(0.012, 0.085, radius);
  float rays = pow(0.5 + 0.5 * cos(angle * 6.0 + time * 0.7), 17.0) * exp(-14.0 * radius);
  vec3 light = pulse * (
    vec3(0.33, 0.055, 0.62) * haze
    + vec3(0.96, 0.24, 0.84) * corona
    + vec3(0.82, 0.77, 1.0) * rays
    + vec3(1.0, 0.93, 1.0) * center
  );
  outColor = vec4(light, min(1.0, max(light.r, max(light.g, light.b))));
}`;

const PLASMA_VERTEX = `#version 300 es
precision highp float;

layout(location = 0) in vec3 a_position;
layout(location = 1) in vec4 a_glow;
uniform vec4 u_pose;
uniform float u_depth;
uniform float u_pixels;
uniform float u_energy;
out vec3 v_light;
out float v_opacity;
out float v_depth;

vec2 spin(vec2 point, float angle) {
  float c = cos(angle);
  float s = sin(angle);
  return mat2(c, s, -s, c) * point;
}

void main() {
  vec3 point = a_position * u_pose.w;
  point.yz = spin(point.yz, u_pose.x);
  point.xz = spin(point.xz, u_pose.y);
  point.xy = spin(point.xy, u_pose.z);
  float distance = max(0.28, 1.0 - 0.58 * point.z - u_depth);
  float foreground = smoothstep(-0.6, 0.65, point.z);
  gl_Position = vec4(point.xy * 0.85, -point.z * 0.28, distance);
  gl_PointSize = a_glow.z * u_pixels * u_pose.w * mix(1.21, 1.0, foreground) / distance;

  float tint = a_glow.x;
  vec3 violet = vec3(0.61, 0.23, 1.0);
  vec3 pink = vec3(1.0, 0.23, 0.68);
  vec3 cyan = vec3(0.18, 0.86, 1.0);
  vec3 orange = vec3(1.0, 0.52, 0.21);
  vec3 plasma = mix(violet, pink, smoothstep(0.0, 0.35, tint));
  plasma = mix(plasma, cyan, smoothstep(0.42, 0.68, tint));
  plasma = mix(plasma, orange, smoothstep(0.85, 1.0, tint));
  vec3 hot = mix(plasma, vec3(1.0, 0.87, 1.0), pow(a_glow.w, 4.0) * 0.65);
  v_light = mix(hot * vec3(0.72, 0.82, 1.0), hot, foreground);
  v_opacity = a_glow.y * mix(0.62, 1.23, foreground) * u_energy;
  v_depth = point.z;
}`;

const PLASMA_FRAGMENT = `#version 300 es
precision mediump float;

in vec3 v_light;
in float v_opacity;
in float v_depth;
uniform bool u_near;
out vec4 outColor;

void main() {
  if (u_near != (v_depth >= 0.0)) discard;
  vec2 point = 2.0 * gl_PointCoord - 1.0;
  float radiusSquared = dot(point, point);
  float glow = exp(-3.4 * radiusSquared) * (1.0 - smoothstep(0.52, 1.0, radiusSquared));
  outColor = vec4(v_light, v_opacity * glow);
}`;

const FLOATS_PER_PARTICLE = 7;

function createProgram(gl, vertexSource, fragmentSource) {
  const program = gl.createProgram();
  for (const [type, source] of [[gl.VERTEX_SHADER, vertexSource], [gl.FRAGMENT_SHADER, fragmentSource]]) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      throw new Error(gl.getShaderInfoLog(shader));
    }
    gl.attachShader(program, shader);
    gl.deleteShader(shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    throw new Error(gl.getProgramInfoLog(program));
  }
  return program;
}

export function createPlasmaRenderer(canvas, engine) {
  const gl = canvas.getContext("webgl2", { alpha: true, antialias: false, depth: false, preserveDrawingBuffer: true });
  if (!gl) return null;

  const core = createProgram(gl, CORE_VERTEX, CORE_FRAGMENT);
  const plasma = createProgram(gl, PLASMA_VERTEX, PLASMA_FRAGMENT);
  const coreState = gl.getUniformLocation(core, "u_core");
  const resolution = gl.getUniformLocation(core, "u_resolution");
  const lens = gl.getUniformLocation(plasma, "u_pose");
  const distance = gl.getUniformLocation(plasma, "u_depth");
  const near = gl.getUniformLocation(plasma, "u_near");
  const pixelScale = gl.getUniformLocation(plasma, "u_pixels");
  const pulse = gl.getUniformLocation(plasma, "u_energy");
  const particleCount = engine.star_particle_count();
  const vertexCount = particleCount * FLOATS_PER_PARTICLE;
  const vertices = gl.createBuffer();
  const points = gl.createVertexArray();
  const stride = FLOATS_PER_PARTICLE * Float32Array.BYTES_PER_ELEMENT;
  let targetPixels = canvas.width;
  gl.bindVertexArray(points);
  gl.bindBuffer(gl.ARRAY_BUFFER, vertices);
  gl.bufferData(gl.ARRAY_BUFFER, particleCount * stride, gl.DYNAMIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, stride, 0);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 4, gl.FLOAT, false, stride, 3 * Float32Array.BYTES_PER_ELEMENT);

  function resize() {
    const pixels = Math.min(600, Math.round(canvas.parentElement.clientWidth * window.devicePixelRatio));
    if (pixels > 0) targetPixels = pixels;
  }

  function render(delta, elapsed, { pitch, yaw, roll, depth, scale, brightness }) {
    if (canvas.width !== targetPixels || canvas.height !== targetPixels) {
      canvas.width = targetPixels;
      canvas.height = targetPixels;
    }
    const bufferOffset = engine.star_particles(delta);
    const frame = new Float32Array(engine.memory.buffer, bufferOffset, vertexCount);
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.enable(gl.BLEND);
    gl.blendFuncSeparate(gl.SRC_ALPHA, gl.ONE, gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.useProgram(plasma);
    gl.bindVertexArray(points);
    gl.bindBuffer(gl.ARRAY_BUFFER, vertices);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, frame);
    gl.uniform4f(lens, pitch, yaw, roll, scale);
    gl.uniform1f(distance, depth);
    gl.uniform1f(pixelScale, canvas.width / 575);
    gl.uniform1f(pulse, brightness);
    gl.uniform1i(near, 0);
    gl.drawArrays(gl.POINTS, 0, particleCount);

    // Яркое ядро закрывает плазму позади, а частицы переднего плана проходят спереди.
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.useProgram(core);
    gl.bindVertexArray(null);
    gl.uniform3f(coreState, elapsed, brightness, scale / (1 - depth));
    gl.uniform1f(resolution, canvas.width);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    gl.blendFuncSeparate(gl.SRC_ALPHA, gl.ONE, gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.useProgram(plasma);
    gl.bindVertexArray(points);
    gl.uniform1i(near, 1);
    gl.drawArrays(gl.POINTS, 0, particleCount);
  }

  resize();
  return { render, resize };
}
