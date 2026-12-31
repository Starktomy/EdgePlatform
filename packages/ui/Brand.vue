<template>
  <div class="brand">
    <svg aria-hidden="true" width="32" height="32" viewBox="0 0 32 32">
      <path fill="#f58220" d="M1 10 8 2h23l-7 8Z"/>
      <path fill="#fbab32" d="M1 20l7-8h19l-7 8Z"/>
      <path fill="#e95010" d="M1 22h23l7 8H8Z"/>
    </svg>
    <strong>Edge<span>Platform</span></strong>
    <small v-if="$slots.default"><slot/></small>
  </div>
</template>
