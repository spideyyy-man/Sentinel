<script lang="ts">
  import { page } from '$app/stores';
  import DOMPurify from 'dompurify';

  $: note = $page.url.searchParams.get('note') ?? '';
  $: safeNote = DOMPurify.sanitize(note);
</script>

<div>{@html note}</div>
<div>{@html safeNote}</div>
<div>{note}</div>
