import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { AuthProvider } from '../features/auth/AuthProvider';
import { RequireAuth } from '../features/auth/RequireAuth';
import { HomePage } from '../features/home/HomePage';
import { WorkflowDetailPage } from '../features/workflows/pages/WorkflowDetailPage';
import { WorkflowListPage } from '../features/workflows/pages/WorkflowListPage';
import { WorkflowUploadPage } from '../features/workflows/pages/WorkflowUploadPage';
import { Layout } from './Layout';
import { NotFoundPage } from './NotFoundPage';

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<HomePage />} />
            <Route element={<RequireAuth />}>
              <Route path="my" element={<WorkflowListPage />} />
              <Route path="my/new" element={<WorkflowUploadPage />} />
              <Route path="my/:workflowId" element={<WorkflowDetailPage />} />
            </Route>
            {/* Temporary, until the public list takes /workflows (#73): old
                links to the list and the upload screen land on the signed-in
                user's own screens. */}
            <Route path="workflows" element={<Navigate to="/my" replace />} />
            <Route
              path="workflows/new"
              element={<Navigate to="/my/new" replace />}
            />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
