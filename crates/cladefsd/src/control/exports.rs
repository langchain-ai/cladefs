// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! 9P and NFSv4 export control RPCs, sharing common serve/stop/list plumbing.

use super::Control;
use super::proto::*;
use super::status::{cell_id, status};
use crate::export::{Exported, Protocol};
use tonic::{Request, Response, Status};

macro_rules! export_proto_entry {
    ($ty:ident, $e:expr) => {
        $ty {
            tenant: $e.key.0.tenant,
            cell: $e.key.0.id,
            version: $e.key.1,
            address: $e.address,
            read_only: $e.read_only,
            tls: $e.tls,
            connections: $e.connections,
            bytes_sent: $e.bytes_sent,
            bytes_received: $e.bytes_received,
            errors: $e.errors,
        }
    };
}

impl Control {
    async fn serve_export(
        &self,
        tenant: u64,
        cell: u64,
        version: u64,
        protocol: Protocol,
        read_only: bool,
        listen_addr: String,
    ) -> Result<Exported, Status> {
        let of = cell_id(tenant, cell)?;
        let listen = (!listen_addr.is_empty()).then_some(listen_addr);
        match crate::export::serve(&self.daemon, (of, version, protocol), read_only, listen).await {
            Ok(exported) => Ok(exported),
            Err(err) => Err(self.status_for_cell(of, err).await),
        }
    }

    async fn stop_export(
        &self,
        tenant: u64,
        cell: u64,
        version: u64,
        protocol: Protocol,
        force: bool,
    ) -> Result<(), Status> {
        let of = cell_id(tenant, cell)?;
        crate::export::stop(&self.daemon, (of, version, protocol), force).await.map_err(status)
    }

    pub(super) async fn serve9p_rpc(
        &self,
        request: Request<Serve9pRequest>,
    ) -> Result<Response<Serve9pResponse>, Status> {
        let Serve9pRequest { tenant, cell, version, read_only, listen_addr } = request.into_inner();
        let exported = self
            .serve_export(tenant, cell, version, Protocol::NineP, read_only, listen_addr)
            .await?;
        Ok(Response::new(Serve9pResponse {
            address: exported.address,
            read_only: exported.read_only,
            tls: exported.tls,
        }))
    }

    pub(super) async fn stop9p_rpc(
        &self,
        request: Request<Stop9pRequest>,
    ) -> Result<Response<Stop9pResponse>, Status> {
        let Stop9pRequest { tenant, cell, version, force } = request.into_inner();
        self.stop_export(tenant, cell, version, Protocol::NineP, force).await?;
        Ok(Response::new(Stop9pResponse {}))
    }

    pub(super) async fn list9p_exports_rpc(
        &self,
        _: Request<List9pExportsRequest>,
    ) -> Result<Response<List9pExportsResponse>, Status> {
        let exports = crate::export::list(&self.daemon, Protocol::NineP)
            .into_iter()
            .map(|e| export_proto_entry!(Export9p, e))
            .collect();
        Ok(Response::new(List9pExportsResponse { exports }))
    }

    pub(super) async fn serve_nfs_rpc(
        &self,
        request: Request<ServeNfsRequest>,
    ) -> Result<Response<ServeNfsResponse>, Status> {
        let ServeNfsRequest { tenant, cell, version, read_only, listen_addr } =
            request.into_inner();
        let exported = self
            .serve_export(tenant, cell, version, Protocol::Nfs4, read_only, listen_addr)
            .await?;
        Ok(Response::new(ServeNfsResponse {
            address: exported.address,
            read_only: exported.read_only,
            tls: exported.tls,
        }))
    }

    pub(super) async fn stop_nfs_rpc(
        &self,
        request: Request<StopNfsRequest>,
    ) -> Result<Response<StopNfsResponse>, Status> {
        let StopNfsRequest { tenant, cell, version, force } = request.into_inner();
        self.stop_export(tenant, cell, version, Protocol::Nfs4, force).await?;
        Ok(Response::new(StopNfsResponse {}))
    }

    pub(super) async fn list_nfs_exports_rpc(
        &self,
        _: Request<ListNfsExportsRequest>,
    ) -> Result<Response<ListNfsExportsResponse>, Status> {
        let exports = crate::export::list(&self.daemon, Protocol::Nfs4)
            .into_iter()
            .map(|e| export_proto_entry!(ExportNfs, e))
            .collect();
        Ok(Response::new(ListNfsExportsResponse { exports }))
    }
}
