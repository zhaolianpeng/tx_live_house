import { createContext, useContext } from 'react'
import type { User } from './api/client'

export interface AppContextValue {
  user: User | null
  setUser: (u: User | null) => void
  navigate: (path: string) => void
  toast: (title: string, message?: string, kind?: 'ok' | 'error') => void
  reload: () => void
  tick: number
}

export const AppContext = createContext<AppContextValue>({
  user: null,
  setUser: () => {},
  navigate: () => {},
  toast: () => {},
  reload: () => {},
  tick: 0,
})

export const useApp = () => useContext(AppContext)
