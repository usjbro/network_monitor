'use client';
// KAN-331: one section's grid. The only file that imports react-grid-layout's
// React component. Mouse drag and resize report when they end; the
// keyboard goes through the same layout operations (lib/dashboards/layout-ops),
// so both produce the same layouts. Render it client-only: the grid sets
// positions as inline styles, which the CSP allows only from script.
import React, { useState } from 'react';
import GridLayout, { useContainerWidth, type Layout } from 'react-grid-layout';
import { verticalCompactor } from 'react-grid-layout/core';
import 'react-grid-layout/css/styles.css';
import type { Dashboard, Section } from '@/lib/dashboards/schema';
import { adjacentSectionId, applyGridLayout, gadgetsInReadingOrder, keyboardStep, moveToSection, type Step } from '@/lib/dashboards/layout-ops';
import { GadgetFrame, type GadgetAction } from './GadgetFrame';

export type EditOp = (d: Dashboard) => Dashboard;

interface SectionGridProps {
  dashboard: Dashboard;
  section: Section;
  mode: 'view' | 'edit';
  onEdit: (op: EditOp) => void;
  announce: (text: string) => void;
  onMaximize: (gadgetId: string) => void;
  onMenu: (gadgetId: string, action: GadgetAction) => void;
  /** Fixed width (tests); otherwise the container is measured. */
  width?: number;
}

const ROW_HEIGHT = 60;
const ARROWS: Record<string, Step> = { ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down' };

function sameItems(section: Section, layout: Layout): boolean {
  return section.items.every((i) => {
    const l = layout.find((g) => g.i === i.gadgetId);
    return !l || (l.x === i.x && l.y === i.y && l.w === i.w && l.h === i.h);
  });
}

export function SectionGrid({ dashboard, section, mode, onEdit, announce, onMaximize, onMenu, width }: SectionGridProps) {
  const { width: measuredWidth, containerRef } = useContainerWidth();
  const [picked, setPicked] = useState<{ gadgetId: string; snapshot: Section['items'] } | null>(null);
  const cols = dashboard.layout.cols;
  const titleOf = (id: string) => dashboard.gadgets.find((g) => g.id === id)?.title ?? 'Gadget';

  const focusGadget = (id: string) => {
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-gadget-id="${id}"]`)?.focus());
  };

  const onKey = (gadgetId: string) => (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (mode !== 'edit' || event.target !== event.currentTarget) return;
    const title = titleOf(gadgetId);
    const isPicked = picked?.gadgetId === gadgetId;

    if (!isPicked) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        setPicked({ gadgetId, snapshot: section.items });
        announce(`Picked up ${title}. Arrow keys move, Shift and arrow keys resize, Enter drops, Escape cancels.`);
      } else if (event.key === 'Delete') {
        event.preventDefault();
        onMenu(gadgetId, 'remove');
      }
      return;
    }

    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      setPicked(null);
      announce(`${title} dropped`);
    } else if (event.key === 'Escape') {
      event.preventDefault();
      // Put back this section's positions from the pick-up; other edits made meanwhile stay.
      const grid = picked.snapshot.map((i) => ({ i: i.gadgetId, x: i.x, y: i.y, w: i.w, h: i.h }));
      setPicked(null);
      onEdit((d) => applyGridLayout(d, section.id, grid));
      announce('Move cancelled');
    } else if (event.altKey && (event.key === 'ArrowUp' || event.key === 'ArrowDown')) {
      event.preventDefault();
      const target = adjacentSectionId(dashboard, section.id, event.key === 'ArrowUp' ? -1 : 1);
      const next = target ? moveToSection(dashboard, gadgetId, target) : dashboard;
      if (next === dashboard) {
        announce(`${title} can't go further`);
        return;
      }
      setPicked(null);
      onEdit((d) => moveToSection(d, gadgetId, target!));
      const targetTitle = next.layout.tabs.flatMap((t) => t.sections).find((s) => s.id === target)?.title || 'Untitled section';
      announce(`${title} moved to section ${targetTitle}`);
      focusGadget(gadgetId);
    } else if (ARROWS[event.key]) {
      event.preventDefault();
      const step = ARROWS[event.key];
      const resize = event.shiftKey;
      const next = keyboardStep(dashboard, section.id, gadgetId, step, resize ? 'resize' : 'move');
      if (next === dashboard) {
        announce(`${title} can't go further`);
        return;
      }
      onEdit((d) => keyboardStep(d, section.id, gadgetId, step, resize ? 'resize' : 'move'));
      const item = next.layout.tabs.flatMap((t) => t.sections).flatMap((s) => s.items).find((i) => i.gadgetId === gadgetId)!;
      announce(resize ? `${title} resized to ${item.w} by ${item.h}` : `${title} moved to column ${item.x + 1}, row ${item.y + 1}`);
      focusGadget(gadgetId); // reading order may have moved its element, which drops focus
    }
  };

  // Positions come from the grid only when a mouse drag or resize ends. Its
  // onLayoutChange also fires with its internal, older layout after our layout
  // prop changes, which would undo keyboard edits.
  const commitGrid = (next: Layout) => {
    if (mode !== 'edit' || sameItems(section, next)) return;
    onEdit((d) => applyGridLayout(d, section.id, next));
  };

  const layout: Layout = section.items.map((i) => ({ i: i.gadgetId, x: i.x, y: i.y, w: i.w, h: i.h }));

  return (
    <div ref={containerRef} className="w-full">
      <GridLayout
        width={width ?? measuredWidth}
        layout={layout}
        gridConfig={{ cols, rowHeight: ROW_HEIGHT, margin: [12, 12] }}
        dragConfig={{ enabled: mode === 'edit', handle: '.gadget-drag-handle' }}
        resizeConfig={{ enabled: mode === 'edit' }}
        compactor={verticalCompactor}
        onDragStop={commitGrid}
        onResizeStop={commitGrid}
      >
        {/* Reading order (row, then column) so Tab follows the screen; the grid places items from layout. */}
        {gadgetsInReadingOrder(section).map((i) => {
          const gadget = dashboard.gadgets.find((g) => g.id === i.gadgetId);
          if (!gadget) return null;
          return (
            <div key={i.gadgetId} data-grid-x={i.x} data-grid-y={i.y} data-grid-w={i.w} data-grid-h={i.h}>
              <GadgetFrame
                gadget={gadget}
                mode={mode}
                picked={picked?.gadgetId === i.gadgetId}
                onKeyDown={onKey(i.gadgetId)}
                onMaximize={() => onMaximize(i.gadgetId)}
                onMenu={(action) => onMenu(i.gadgetId, action)}
              />
            </div>
          );
        })}
      </GridLayout>
    </div>
  );
}
