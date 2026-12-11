/*
!##########################################################################
! CRANE PLAN OF ACTION AND MILESTONE AUTOMATION TOOL (C-PAT) SOFTWARE
! Use is governed by the Open Source Academic Research License Agreement
! contained in the LICENSE.MD file, which is part of this software package.
! BY USING OR MODIFYING THIS SOFTWARE, YOU ARE AGREEING TO THE TERMS AND
! CONDITIONS OF THE LICENSE.
!##########################################################################
*/

import { ChangeDetectionStrategy, Component, DestroyRef, OnInit, inject, signal, viewChild, viewChildren } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { finalize } from 'rxjs/operators';
import { MessageService } from 'primeng/api';
import { ButtonModule } from 'primeng/button';
import { CardModule } from 'primeng/card';
import { TabsModule } from 'primeng/tabs';
import { TooltipModule } from 'primeng/tooltip';
import { getErrorMessage } from '../../../common/utils/error-utils';
import { IntegrationService } from '../integration.service';
import { TenableSolutionsComponent } from './components/solutions/tenableSolutions.component';
import { TenableSelectedVulnerabilitiesComponent } from './components/tenableSelectedVulnerabilities/tenableSelectedVulnerabilities.component';
import { TenableVulnerabilitiesComponent } from './components/tenableVulnerabilities/tenableVulnerabilities.component';
import { TourPrimeNg } from 'ngx-ui-tour-primeng';

@Component({
  selector: 'cpat-tenable',
  standalone: true,
  imports: [TabsModule, CardModule, ButtonModule, TooltipModule, TenableVulnerabilitiesComponent, TenableSelectedVulnerabilitiesComponent, TenableSolutionsComponent, TourPrimeNg],
  templateUrl: './tenable.component.html',
  styleUrls: ['./tenable.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class TenableComponent implements OnInit {
  readonly tabComponent = viewChild<any>('tabComponent');
  readonly vulnerabilitiesComponent = viewChild.required(TenableVulnerabilitiesComponent);
  private readonly vulnerabilityTabs = viewChildren(TenableVulnerabilitiesComponent);
  private readonly selectedVulnerabilityTabs = viewChildren(TenableSelectedVulnerabilitiesComponent);
  private readonly solutionsTab = viewChild(TenableSolutionsComponent);

  private readonly integrationService = inject(IntegrationService);
  private readonly messageService = inject(MessageService);
  private readonly destroyRef = inject(DestroyRef);

  refreshing = signal(false);

  mainTotal = signal(0);
  thirtyPlusTotal = signal(0);
  exploitableTotal = signal(0);
  iavVulnerabilitiesCount = signal(0);
  taskOrderCount = signal(0);
  failedCredentialCount = signal(0);
  seolCount = signal(0);
  activeTabIndex = signal('0');
  sidebarVisible = signal(false);
  loadedTabs: Set<string> = new Set(['0']);

  ngOnInit() {
    const vulnState = sessionStorage.getItem('tenableFilterState');

    if (vulnState) {
      const savedState = JSON.parse(vulnState);

      if (savedState.parentTabIndex !== undefined) {
        this.activeTabIndex.set(String(savedState.parentTabIndex));
        this.loadedTabs.add(this.activeTabIndex());
      }
    } else {
      this.activeTabIndex.set('0');
      this.loadedTabs.add('0');
    }
  }

  onTabChange(index: any): void {
    this.activeTabIndex.set(String(index));

    if (!this.loadedTabs.has(this.activeTabIndex())) {
      this.loadedTabs.add(this.activeTabIndex());
    }

    this.sidebarVisible.set(false);
  }

  /** Drops cached scanner data, then reloads every tab that has been opened, keeping each tab's filters. */
  refreshNow(): void {
    if (this.refreshing()) return;

    this.refreshing.set(true);
    this.integrationService
      .refreshScannerData()
      .pipe(
        finalize(() => this.refreshing.set(false)),
        takeUntilDestroyed(this.destroyRef)
      )
      .subscribe({
        next: () => {
          for (const tab of [...this.vulnerabilityTabs(), ...this.selectedVulnerabilityTabs(), this.solutionsTab()]) {
            tab?.refresh();
          }
        },
        error: (error) => {
          this.messageService.add({ severity: 'error', summary: 'Error', detail: `Unable to refresh scan data: ${getErrorMessage(error)}` });
        }
      });
  }

  onSidebarToggle(visible: boolean): void {
    this.sidebarVisible.set(visible);
  }
}
