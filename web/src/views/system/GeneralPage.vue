<script setup lang="ts">
import { useAuthStore } from '@/stores/auth'
import AiAssistantSection from '@/views/system/AiAssistantSection.vue'
import FetchedAliasesSection from '@/views/system/FetchedAliasesSection.vue'
import LogsSection from '@/views/system/LogsSection.vue'
import ManagementSection from '@/views/system/ManagementSection.vue'

const auth = useAuthStore()
</script>

<template>
  <div class="space-y-5">
    <ManagementSection />
    <FetchedAliasesSection />
    <AiAssistantSection v-if="auth.isAdmin" />
    <LogsSection />
  </div>
</template>
