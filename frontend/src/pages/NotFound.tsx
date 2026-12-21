import { Link } from 'react-router-dom';
import { ROUTES } from '../routes';
import { primaryButtonClass } from '../helpers/overviewStyles';

function NotFound() {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center px-6 py-16 text-center">
      <h1 className="text-[88px] font-bold leading-none tracking-tight text-sfl-light">404</h1>
      <h2 className="mt-5 text-[22px] font-semibold text-neutral-100">Page not found</h2>
      <Link to={ROUTES.metrics} className={`${primaryButtonClass} mt-5 h-10`}>
        Back to dashboard
      </Link>
    </div>
  );
}

export default NotFound;
