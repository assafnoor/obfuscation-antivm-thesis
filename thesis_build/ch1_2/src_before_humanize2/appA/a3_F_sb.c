void SECRET_1(unsigned long *input , unsigned long *output ) 
{ 
  unsigned long localStaticState[4] ;
  unsigned int _induction1_0_4 ;
  unsigned int _index0_25 ;
  unsigned long _TIG_FN_QyPq_2_SECRET_1_next ;

  {
  {
  _TIG_FN_QyPq_2_SECRET_1_next = 5UL;
  }
  while (1) {
    switch (_TIG_FN_QyPq_2_SECRET_1_next) {
    case 4UL: ;
    if ((unsigned long )_index0_25 < 26UL) {
      {
      _TIG_FN_QyPq_2_SECRET_1_next = 7UL;
      }
    } else {
      {
      _TIG_FN_QyPq_2_SECRET_1_next = 6UL;
      }
    }
    break;
    case 8UL: ;
    return;
    break;
    case 3UL: 
    localStaticState[0UL] = *(input + 0UL) + 790015903UL;
    localStaticState[1UL] = *(input + 0UL) - 416007498UL;
    localStaticState[2UL] = *(input + 0UL) + localStaticState[0UL];
    localStaticState[3UL] = (*(input + 0UL) ^ 287693057UL) | 1626585122UL;
    _induction1_0_4 = 0U;
    _index0_25 = 0U;
    {
    _TIG_FN_QyPq_2_SECRET_1_next = 4UL;
    }
    break;
    case 6UL: 
    *(output + 0UL) = (localStaticState[0UL] + localStaticState[1UL]) ^ localStaticState[2UL] * localStaticState[3UL];
    {
    _TIG_FN_QyPq_2_SECRET_1_next = 8UL;
    }
    break;
    case 5UL: ;
    {
    _TIG_FN_QyPq_2_SECRET_1_next = 3UL;
    }
    break;
    case 7UL: 
    _induction1_0_4 = (unsigned int )(((unsigned long )_induction1_0_4 + 1UL) % 4UL);
    _index0_25 = (unsigned int )((unsigned long )_index0_25 + 2UL);
    {
    _TIG_FN_QyPq_2_SECRET_1_next = 4UL;
    }
    break;
    default: 
    break;
    }
  }
}
}
