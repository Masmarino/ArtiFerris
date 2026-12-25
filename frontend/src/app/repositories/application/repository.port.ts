import { InjectionToken } from '@angular/core'
import { Observable } from 'rxjs'
import {
  CreateRepositoryOptions,
  DockerImageDetails,
  DockerImageScanResult,
  NpmAdvisory,
  NpmDependencyAuditResult,
  NpmPackageDetails,
  RepositoryFormat,
  RepositoryPackages,
  RepositorySummary,
  RepositoryType,
  ScanReport,
} from '../domain/repository.entity'

export interface RepositoryPort {
  list(): Observable<RepositorySummary[]>

  get(id: string): Observable<RepositorySummary>

  /** A personal project by owner username and name, for the public view. */
  getByOwner(username: string, repoName: string): Observable<RepositorySummary>

  /** The same for an organization repository, by slug. */
  getByOrg(slug: string, repoName: string): Observable<RepositorySummary>

  create(
    name: string,
    format: RepositoryFormat,
    repoType: RepositoryType,
    remoteUrl: string | null,
    options?: CreateRepositoryOptions,
  ): Observable<RepositorySummary>

  rename(id: string, name: string): Observable<void>

  setQuota(id: string, quotaBytes: number | null): Observable<void>

  setRetentionPolicy(id: string, keepLastN: number | null): Observable<void>

  setVisibility(id: string, isPublic: boolean): Observable<void>

  delete(id: string): Observable<void>

  addGroupMember(groupId: string, memberRepositoryId: string, position: number): Observable<void>

  removeGroupMember(groupId: string, memberId: string): Observable<void>

  /** One page of the package tree; pass the previous `next_after` as `after` for the next. */
  packages(id: string, after?: string | null): Observable<RepositoryPackages>

  npmPackageDetails(id: string, name: string): Observable<NpmPackageDetails>

  deleteNpmPackage(id: string, name: string): Observable<void>

  deleteNpmPackageVersion(id: string, name: string, version: string): Observable<void>

  npmPackageAudit(id: string, name: string): Observable<NpmAdvisory[]>

  getDependencyAudit(
    id: string,
    name: string,
    version: string,
  ): Observable<ScanReport<NpmDependencyAuditResult>>

  scanDependencyTree(
    id: string,
    name: string,
    version: string,
  ): Observable<ScanReport<NpmDependencyAuditResult>>

  dockerImageDetails(id: string, imageName: string): Observable<DockerImageDetails>

  deleteDockerImage(id: string, imageName: string): Observable<void>

  deleteDockerTag(id: string, imageName: string, tag: string): Observable<void>

  getDockerImageScan(
    id: string,
    imageName: string,
    tag: string,
  ): Observable<ScanReport<DockerImageScanResult>>

  scanDockerImage(
    id: string,
    imageName: string,
    tag: string,
  ): Observable<ScanReport<DockerImageScanResult>>
}

export const REPOSITORY_PORT = new InjectionToken<RepositoryPort>('RepositoryPort')
