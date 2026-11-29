void SECRET_1(unsigned long *input , unsigned long *output )
{
  unsigned long localStaticState[4] ;
  unsigned long _TIG_FN_DUed_2_SECRET_1_next ;

  {
  {
  _TIG_FN_DUed_2_SECRET_1_next = 4UL;
  }
  while (1) {
    switch (_TIG_FN_DUed_2_SECRET_1_next) {
    case 4UL: ;
    {
    _TIG_FN_DUed_2_SECRET_1_next = 3UL;
    }
    break;
    case 8UL:
    localStaticState[3UL]
        = localStaticState[(unsigned long )((int )localStaticState[0UL]) % 4UL]
        * localStaticState[0UL];
    {
    _TIG_FN_DUed_2_SECRET_1_next = 10UL;
    }
    break;
    case 1UL: ;
    if ((localStaticState[2UL] & 16UL) >> 4UL) {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 9UL;
      }
    } else {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 8UL;
      }
    }
    break;
    case 3UL:
    localStaticState[0UL] = *(input + 0UL) + 252205722UL;
    localStaticState[1UL] = *(input + 0UL) * 677729128UL + localStaticState[0UL]
        * 935515513UL;
    localStaticState[2UL] = *(input + 0UL) + localStaticState[0UL]
        * localStaticState[1UL];
    localStaticState[3UL] = (*(input + 0UL) | 861771095UL) - (localStaticState[0UL]
        + localStaticState[1UL] * 263866500UL);
    {
    _TIG_FN_DUed_2_SECRET_1_next = 0UL;
    }
    break;
    case 11UL:
    localStaticState[(unsigned long )((int )localStaticState[0UL]) % 4UL]
        *= localStaticState[(unsigned long )((int )localStaticState[0UL]) % 4UL];
    {
    _TIG_FN_DUed_2_SECRET_1_next = 10UL;
    }
    break;
    case 9UL:
    localStaticState[(unsigned long )((int )localStaticState[2UL]) % 4UL]
        = localStaticState[3UL]
        + localStaticState[(unsigned long )((int )localStaticState[0UL]) % 4UL];
    {
    _TIG_FN_DUed_2_SECRET_1_next = 10UL;
    }
    break;
    case 6UL: ;
    if ((localStaticState[2UL] & 8UL) >> 3UL) {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 11UL;
      }
    } else {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 7UL;
      }
    }
    break;
    case 5UL: ;
    if ((localStaticState[3UL] & 16UL) >> 4UL) {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 1UL;
      }
    } else {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 6UL;
      }
    }
    break;
    case 10UL:
    *(output + 0UL) = (localStaticState[0UL] + localStaticState[1UL])
        + (localStaticState[2UL] - localStaticState[3UL]);
    {
    _TIG_FN_DUed_2_SECRET_1_next = 2UL;
    }
    break;
    case 0UL: ;
    if ((localStaticState[0UL] & 16UL) >> 4UL) {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 5UL;
      }
    } else {
      {
      _TIG_FN_DUed_2_SECRET_1_next = 10UL;
      }
    }
    break;
    case 7UL:
    localStaticState[1UL] = localStaticState[2UL]
        + localStaticState[(unsigned long )((int )localStaticState[1UL]) % 4UL];
    {
    _TIG_FN_DUed_2_SECRET_1_next = 10UL;
    }
    break;
    case 2UL: ;
    return;
    break;
    default:
    break;
    }
  }
}
}
