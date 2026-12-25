import type { Meta, StoryObj } from '@storybook/angular-vite'
import { expect, within } from 'storybook/test'
import { NOT_SCANNED, SCANNED, scanState } from '../domain/scan.fixtures'
import { ScanStatusBadge } from './scan-status'

const meta: Meta<ScanStatusBadge> = {
  title: 'Repositories/ScanStatusBadge',
  component: ScanStatusBadge,
}
export default meta

type Story = StoryObj<ScanStatusBadge>

const summary = { critical: 1, high: 3, medium: 0, low: 2 }

function shows(label: string): Story['play'] {
  return async ({ canvasElement }) => {
    expect(within(canvasElement).getByText(label)).toBeInTheDocument()
  }
}

export const NotScanned: Story = { args: { scan: NOT_SCANNED }, play: shows('Non analysé') }

export const Pending: Story = { args: { scan: scanState('pending') }, play: shows('En attente') }

export const Rescanning: Story = {
  args: { scan: scanState('scanning'), summary },
  play: shows('Analyse en cours'),
}

export const Failed: Story = {
  args: { scan: scanState('failed') },
  play: shows("Échec de l'analyse"),
}

export const Unsupported: Story = {
  args: { scan: scanState('failed', { failure_reason: 'unsupported' }) },
  play: shows('Non analysable'),
}

export const Scanned: Story = {
  args: { scan: SCANNED, summary },
  play: async ({ canvasElement }) => {
    expect(
      within(canvasElement).getByLabelText('1 vulnérabilité de sévérité critique'),
    ).toBeInTheDocument()
  },
}
