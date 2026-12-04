import { lazy } from 'react';

export const ClassificationDetailScreen = lazy(() => import('../components/ClassificationDetailScreen').then(m => ({ default: m.ClassificationDetailScreen })));
export const FindingDetailScreen = lazy(() => import('../components/FindingDetailScreen').then(m => ({ default: m.FindingDetailScreen })));
export const FindingRegistryScreen = lazy(() => import('../components/FindingRegistryScreen').then(m => ({ default: m.FindingRegistryScreen })));
export const SecurityOverviewScreen = lazy(() => import('../components/SecurityOverviewScreen').then(m => ({ default: m.SecurityOverviewScreen })));
export const LocalStatusPrivacyModal = lazy(() => import('../components/LocalStatusPrivacyModal').then(m => ({ default: m.LocalStatusPrivacyModal })));
export const SentinelSceneCanvas = lazy(() => import('../three/SentinelSceneCanvas').then(m => ({ default: m.SentinelSceneCanvas })));
export const ScanManagementPanel = lazy(() => import('../components/ScanManagementPanel').then(m => ({ default: m.ScanManagementPanel })));
export const FindingReviewPanel = lazy(() => import('../components/ScanManagementPanel').then(m => ({ default: m.FindingReviewPanel })));
