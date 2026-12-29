import { useOutletContext } from 'react-router'
import type { usePurrwall } from './usePurrwall'

export type DashboardContext = ReturnType<typeof usePurrwall>
export const useDashboard = () => useOutletContext<DashboardContext>()
