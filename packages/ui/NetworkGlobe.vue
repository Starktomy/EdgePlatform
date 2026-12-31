<template>
  <div class="globe" aria-hidden="true">
    <div class="sphere"></div>
    <svg fill="none" viewBox="0 0 600 600">
      <g stroke="currentColor" stroke-width="1.5">
        <path d="M122 202Q215 54 383 248T490 480 M383 248Q350 242 292 412 M122 202Q235 166 292 412"/>
        <path d="M383 248Q474 115 502 205 M118 346Q180 464 292 412 M292 412Q348 354 490 480" stroke-dasharray="6 6"/>
      </g>
      <g v-for="(p, i) in [[122,202],[383,248],[490,480],[292,412],[502,205],[118,346]]" :key="i"
        :transform="'translate(' + p.join(' ') + ')'">
        <circle r="18" fill="currentColor" opacity=".14"/>
        <circle r="7" stroke="var(--surface)" stroke-width="3" fill="currentColor"/>
      </g>
    </svg>
  </div>
</template>

<style scoped>
.globe { color: var(--route); aspect-ratio: 1; position: relative; pointer-events: none; }
.sphere, .sphere::after, svg { position: absolute; inset: 0; width: 100%; border-radius: 50%; }
.sphere {
  border: 1px solid var(--rule);
  background: radial-gradient(circle at 36% 30%, var(--surface) 8%, var(--sidebar) 52%, var(--rule) 118%);
  box-shadow: 0 0 0 12px color-mix(in srgb, var(--rule) 24%, transparent), 0 0 0 26px color-mix(in srgb, var(--rule) 12%, transparent);
}
.sphere::after {
  content: "";
  background: linear-gradient(130deg, var(--muted), var(--ink), var(--muted));
  opacity: .46;
  mask: url('./earth.svg') center / contain no-repeat;
}
</style>
