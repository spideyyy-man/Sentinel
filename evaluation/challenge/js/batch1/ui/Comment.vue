<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import DOMPurify from 'dompurify';

const route = useRoute();
const raw = computed(() => String(route.query.msg ?? ''));
const clean = computed(() => DOMPurify.sanitize(raw.value));
</script>

<template>
  <div v-html="raw"></div>
  <div v-html="clean"></div>
  <p>{{ raw }}</p>
</template>
