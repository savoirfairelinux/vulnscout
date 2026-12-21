import { TriangleAlert } from 'lucide-react';
import infinityLoader from '/infinity_loader.svg';
import VersionDisplay from '../components/VersionDisplay';

type Props = {
  topline?: string;
  details?: string;
}

function Loading(
  {
    topline = 'Vulnerability analysis is running...',
    details = 'Step 0 : starting script'
  }: Readonly<Props>
) {
  // App reports a failed status poll as an "Error ..." topline.
  const failed = /^error/i.test(topline);
  return (
    <div className='flex min-h-screen w-screen flex-col items-center justify-center bg-neutral-800 px-6 py-16 text-center text-neutral-100'>
        {failed
          ? <span className='flex h-[50px] w-[50px] items-center justify-center rounded-[14px] bg-cyan-900/40'>
              <TriangleAlert aria-hidden='true' size={22} className='text-sfl-light' />
            </span>
          : <img src={infinityLoader} alt='Loading animation' className='w-[150px]' />}
        <h1 id='topline' className='mt-6 text-[22px] font-semibold leading-tight'>{topline}</h1>
        {details && <h2 id='details' className='mt-2 max-w-[640px] text-[14px] leading-6 text-neutral-400'>{details}</h2>}
        <VersionDisplay />
    </div>
  )
}

export default Loading
