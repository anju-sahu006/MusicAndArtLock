import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '@/App';
import { OnboardingWizard } from '@/components/onboarding/OnboardingWizard';
import { RecoveryKeyStep } from '@/components/onboarding/RecoveryKeyStep';
import { useAppStore } from '@/stores/appStore';

describe('DrawTune Lock Phase 2 Dashboard & Browser Preview Safeguards', () => {
  beforeEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    useAppStore.setState({
      activeSection: 'dashboard',
      isVaultUnlocked: true,
      showOnboarding: false,
      vaultExists: false,
      stealthBlur: false,
      sidebarCollapsed: false,
      items: [],
      auditLogs: [],
      totalEncryptedBytes: 0,
      actionError: null,
      lastNotice: null,
    });
  });

  it('renders approved dashboard cards without fabricated scores in browser preview mode', async () => {
    await act(async () => {
      render(<App />);
    });

    expect(screen.getByText('Vault Command Dashboard')).toBeInTheDocument();
    expect(screen.getByText('Protected Items')).toBeInTheDocument();
    expect(screen.getByText('Storage Encrypted')).toBeInTheDocument();
    expect(screen.getByText('Security Posture Score')).toBeInTheDocument();
    expect(screen.getByText('Quick Lock Dropzone')).toBeInTheDocument();
    expect(screen.getByText('Recent Activity')).toBeInTheDocument();
    expect(screen.getByLabelText('Primary Vault Navigation')).toBeInTheDocument();
    expect(screen.getByLabelText('Aura AI Assistant')).toBeInTheDocument();

    // Must not display fabricated 96/100 score when native backend is absent
    expect(screen.getByText('—')).toBeInTheDocument();
    expect(screen.getByText('Unconfirmed (Native Backend Offline)')).toBeInTheDocument();
  });

  it('reports an honest backend-unavailable error when Quick Lock is clicked in browser preview', async () => {
    await act(async () => {
      render(<App />);
    });

    fireEvent.click(screen.getByRole('button', { name: /Quick Lock/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        /Native Rust session lock requires the Tauri desktop runtime/i,
      );
    });
  });

  it('blocks recovery completion unless offline backup checkbox and segments are verified', async () => {
    const onVerified = vi.fn();
    await act(async () => {
      render(<RecoveryKeyStep onVerified={onVerified} />);
    });

    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /Verify & Seal Zero-Knowledge Vault/i }),
      ).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole('button', { name: /Verify & Seal Zero-Knowledge Vault/i }),
    );
    expect(onVerified).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toHaveTextContent(
      /confirm that you have stored your Recovery Key/i,
    );
  });

  it('allows selecting Draw, Rhythm / Melody, or Both during onboarding with Silent Tap Rhythm default', () => {
    render(<OnboardingWizard />);

    fireEvent.change(screen.getByPlaceholderText('Maya Lin'), {
      target: { value: 'Maya Lin' },
    });
    fireEvent.change(screen.getByPlaceholderText('maya@studio.local'), {
      target: { value: 'maya@studio.local' },
    });
    fireEvent.change(screen.getByPlaceholderText('••••••••••••'), {
      target: { value: 'StrongVaultPass#2026' },
    });
    fireEvent.change(screen.getByPlaceholderText('6 digits'), {
      target: { value: '482910' },
    });

    fireEvent.click(
      screen.getByRole('button', { name: /Continue to Behavioral Lock Choice/i }),
    );

    expect(screen.getByText('Hand-Drawn Password')).toBeInTheDocument();
    expect(screen.getByText('Rhythm / Melody')).toBeInTheDocument();
    expect(screen.getByText('Both (Recommended)')).toBeInTheDocument();
    expect(screen.getByText('Silent Tap Rhythm (Default)')).toBeInTheDocument();
    expect(screen.getByText('Microphone Melody (Optional)')).toBeInTheDocument();
  });
});
